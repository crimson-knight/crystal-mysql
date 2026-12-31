require "socket"

# An in-process fake MySQL server that speaks just enough of the wire protocol
# to drive the result-set code paths, with NO real database. It completes the
# v10 handshake over plaintext (the client must connect with `ssl-mode=disabled`)
# and then scripts a result set whose row stream ends the way the tests need:
# either a mid-stream ERR packet (first byte 0xFF, as a statement timeout or a
# KILL QUERY produces) after a chosen number of rows, or a single text row whose
# first value is written in the 8-byte length-encoded form (first byte 0xFE) that
# a naive reader mistakes for the EOF packet.
#
# The server crafts raw bytes on purpose: it must be able to emit sequences the
# real client libraries would never send, which is exactly what reproduces the
# faults. It is test scaffolding, so it stays in spec/support and depends only on
# the standard library.
class ScriptedMysqlServer
  # What the first result on the connection does once the rows run out.
  enum Ending
    # Send an ERR packet (0xFF) after `rows_before_error` rows.
    Error
    # Send one text row whose first value uses the 8-byte (0xFE) length prefix,
    # then a normal EOF. Proves a long value is read as data, not as the end.
    LongValueBeforeEof
  end

  getter port : Int32
  # How many client connections the server has accepted. A reuse that needed a
  # fresh connection (for example after a double release closed the live one)
  # shows up here as a second accept.
  getter connections_accepted : Int32 = 0
  # The first byte of every command received, in order.
  getter list_of_commands = [] of UInt8
  # The id in every COM_STMT_CLOSE received, in order.
  getter list_of_closed_statement_ids = [] of UInt32
  # The ids of the prepared statements the server holds for the current client.
  getter list_of_held_statement_ids = [] of UInt32

  # The SQL of the last COM_STMT_PREPARE. A `DO` answers with OK, without rows.
  @prepared_sql = ""
  @client : TCPSocket?

  # *kind* is `:text` (the trap lands on a COM_QUERY) or `:prepared` (on a
  # COM_STMT_EXECUTE). The first matching command gets the scripted ending; every
  # later command gets a clean one-row result, so the reuse checks have an answer.
  def initialize(
    @kind : Symbol,
    @rows_before_error : Int32,
    @error_code : UInt16 = 3024_u16,
    @error_message : String = "Query execution was interrupted, maximum statement execution time exceeded",
    @ending : Ending = Ending::Error,
    @long_value : String = "abc",
    @statement_id : UInt32 = 1_u32,
  )
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.local_address.port
    @trap_fired = false
    spawn(name: "scripted-mysql-accept") { accept_loop }
  end

  def url : String
    "mysql://root@127.0.0.1:#{@port}/?ssl-mode=disabled"
  end

  def stop : Nil
    @server.close
  rescue
    # already closed
  end

  # Ends the current client's connection, as a server restart does. The client's
  # side notices it later.
  def hang_up : Nil
    @client.try(&.close)
  end

  private def accept_loop : Nil
    while socket = @server.accept?
      @client = socket
      handle_connection(socket)
    end
  rescue
    # the server socket was closed while accepting; the test is done
  end

  private def handle_connection(socket : TCPSocket) : Nil
    @connections_accepted += 1
    list_of_held_statement_ids.clear
    socket.sync = true
    # An answer of several packets goes out without waiting for the client's
    # system to acknowledge each one, about 40 ms on Linux.
    socket.tcp_nodelay = true
    send_handshake(socket)
    read_client_packet(socket) # HandshakeResponse41; contents are not verified
    send_auth_ok(socket)
    command_loop(socket)
  rescue
    # the client went away mid-exchange, which the hang tests do on purpose
  ensure
    socket.close rescue nil
  end

  private def command_loop(socket : TCPSocket) : Nil
    loop do
      payload = read_client_packet(socket)
      return if payload.empty?

      list_of_commands << payload[0]
      case payload[0]
      when 0x01_u8 # COM_QUIT
        # A reset leaves no port waiting. Thousands of connections in a few
        # seconds would otherwise use up the ports of the machine.
        socket.linger = 0
        return
      when 0x03_u8 # COM_QUERY (text protocol)
        serve_query(socket, text: true)
      when 0x16_u8 # COM_STMT_PREPARE
        @prepared_sql = String.new(payload + 1)
        send_prepare_response(socket)
        list_of_held_statement_ids << @statement_id
        @statement_id &+= 1
      when 0x17_u8 # COM_STMT_EXECUTE (binary protocol)
        if !list_of_held_statement_ids.includes?(statement_id_in(payload))
          send_packet(socket, 1, err_packet(1243_u16, "Unknown prepared statement handler"))
        elsif @prepared_sql.starts_with?("DO ")
          send_ok(socket)
        else
          serve_query(socket, text: false)
        end
      when 0x19_u8 # COM_STMT_CLOSE — the server sends nothing back
        list_of_closed_statement_ids << statement_id_in(payload)
        list_of_held_statement_ids.delete(statement_id_in(payload))
      else
        send_ok(socket) # COM_PING, SET, and anything else the pool sends
      end
    end
  end

  private def statement_id_in(payload : Bytes) : UInt32
    IO::ByteFormat::LittleEndian.decode(UInt32, payload[1, 4])
  end

  private def serve_query(socket : TCPSocket, text : Bool) : Nil
    trap_this_one = !@trap_fired && @kind == (text ? :text : :prepared)

    if trap_this_one
      @trap_fired = true
      case @ending
      in Ending::Error
        send_trapped_result(socket, text)
      in Ending::LongValueBeforeEof
        send_long_value_result(socket)
      end
    else
      send_clean_result(socket, text)
    end
  end

  # ----- packet framing -------------------------------------------------------

  private def send_packet(socket : TCPSocket, seq : Int32, payload : Bytes) : Nil
    # One write for the whole packet: a second small write would wait until the
    # client's system acknowledges the first.
    packet = IO::Memory.new(payload.size + 4)
    write_fixed_int(packet, payload.size, 3)
    packet.write_byte((seq & 0xff).to_u8)
    packet.write(payload)
    socket.write(packet.to_slice)
  end

  private def read_client_packet(socket : TCPSocket) : Bytes
    header = Bytes.new(4)
    socket.read_fully(header)
    length = header[0].to_i | (header[1].to_i << 8) | (header[2].to_i << 16)
    payload = Bytes.new(length)
    socket.read_fully(payload) if length > 0
    payload
  rescue IO::EOFError
    Bytes.empty
  end

  # ----- handshake and auth ---------------------------------------------------

  private def send_handshake(socket : TCPSocket) : Nil
    io = IO::Memory.new
    io.write_byte(0x0a_u8) # protocol version 10
    io << "8.0.0-scripted"
    io.write_byte(0_u8)                 # version is null-terminated
    write_fixed_int(io, 1, 4)           # connection/thread id
    8.times { io.write_byte(0x11_u8) }  # auth-plugin-data part 1
    io.write_byte(0_u8)                 # filler
    io.write_byte(0x00_u8)              # capability low byte 1
    io.write_byte(0x82_u8)              # low byte 2: Protocol41 | SecureConnection
    io.write_byte(0x21_u8)              # default collation (utf8_general_ci)
    write_fixed_int(io, 2, 2)           # status flags (autocommit)
    io.write_byte(0x08_u8)              # capability high byte 1: PluginAuth
    io.write_byte(0x00_u8)              # capability high byte 2
    io.write_byte(0x15_u8)              # auth-plugin-data length (21)
    10.times { io.write_byte(0_u8) }    # reserved
    12.times { io.write_byte(0x22_u8) } # auth-plugin-data part 2
    io.write_byte(0_u8)                 # auth-plugin-data null terminator
    io << "mysql_native_password"
    io.write_byte(0_u8)
    send_packet(socket, 0, io.to_slice)
  end

  private def send_auth_ok(socket : TCPSocket) : Nil
    send_packet(socket, 2, ok_payload)
  end

  # A generic OK reply for commands the pool may send that the tests do not
  # script (COM_PING, a SET, and so on), so the connection never stalls.
  private def send_ok(socket : TCPSocket) : Nil
    send_packet(socket, 1, ok_payload)
  end

  private def ok_payload : Bytes
    io = IO::Memory.new
    io.write_byte(0x00_u8)    # OK header
    io.write_byte(0x00_u8)    # affected_rows (length-encoded 0)
    io.write_byte(0x00_u8)    # last_insert_id (length-encoded 0)
    write_fixed_int(io, 2, 2) # status flags
    write_fixed_int(io, 0, 2) # warnings
    io.to_slice
  end

  # ----- result sets ----------------------------------------------------------

  private def send_prepare_response(socket : TCPSocket) : Nil
    io = IO::Memory.new
    io.write_byte(0x00_u8)                # OK status
    write_fixed_int(io, @statement_id, 4) # statement id
    write_fixed_int(io, 1, 2)             # number of columns
    write_fixed_int(io, 0, 2)             # number of params
    io.write_byte(0x00_u8)                # reserved
    write_fixed_int(io, 0, 2)             # warning count
    send_packet(socket, 1, io.to_slice)
    send_packet(socket, 2, column_definition("c", 0x03_u8)) # LONG
    send_packet(socket, 3, eof_packet)
  end

  private def send_trapped_result(socket : TCPSocket, text : Bool) : Nil
    seq = emit_header(socket, text)
    @rows_before_error.times do
      send_packet(socket, seq, data_row(text, 1))
      seq += 1
    end
    send_packet(socket, seq, err_packet)
  end

  private def send_clean_result(socket : TCPSocket, text : Bool) : Nil
    seq = emit_header(socket, text)
    send_packet(socket, seq, clean_row(text))
    seq += 1
    send_packet(socket, seq, eof_packet)
  end

  private def send_long_value_result(socket : TCPSocket) : Nil
    seq = 1
    send_packet(socket, seq, Bytes[0x01_u8]) # one column
    seq += 1
    send_packet(socket, seq, column_definition("c", 0xfd_u8)) # VAR_STRING
    seq += 1
    send_packet(socket, seq, eof_packet)
    seq += 1

    # A row whose first value is written with the 8-byte length prefix (0xFE).
    # The length is small on the wire so the packet stays tiny, but the leading
    # 0xFE is what a naive reader mistakes for EOF. An empty value gives a packet
    # of exactly nine bytes (1 marker + 8 length) — the first size that is not an
    # EOF packet.
    row = IO::Memory.new
    row.write_byte(0xfe_u8)                       # length-encoded integer, 8-byte form
    write_fixed_int(row, @long_value.bytesize, 8) # value length, 8-byte form
    row << @long_value
    send_packet(socket, seq, row.to_slice)
    seq += 1
    send_packet(socket, seq, eof_packet)
  end

  # Sends the column-count packet, one column definition, and the EOF that ends
  # the column definitions. Returns the next sequence number to use for rows.
  private def emit_header(socket : TCPSocket, text : Bool) : Int32
    send_packet(socket, 1, Bytes[0x01_u8]) # one column
    type_code = text ? 0xfd_u8 : 0x03_u8   # VAR_STRING for text, LONG for binary
    send_packet(socket, 2, column_definition("c", type_code))
    send_packet(socket, 3, eof_packet)
    4
  end

  private def column_definition(name : String, type_code : UInt8) : Bytes
    io = IO::Memory.new
    write_lenenc_string(io, "def") # catalog
    write_lenenc_string(io, "db")  # schema
    write_lenenc_string(io, "t")   # table
    write_lenenc_string(io, "t")   # org_table
    write_lenenc_string(io, name)  # name
    write_lenenc_string(io, name)  # org_name
    io.write_byte(0x0c_u8)         # length of the fixed-length fields that follow
    write_fixed_int(io, 33, 2)     # character set
    write_fixed_int(io, 255, 4)    # column length
    io.write_byte(type_code)       # column type
    write_fixed_int(io, 0, 2)      # flags
    io.write_byte(0_u8)            # decimals
    write_fixed_int(io, 0, 2)      # filler (must be zero)
    io.to_slice
  end

  private def eof_packet : Bytes
    # 0xFE plus warnings (2) and status flags (2): five bytes, under the nine-byte
    # threshold that distinguishes an EOF packet from a 0xFE-prefixed long value.
    io = IO::Memory.new
    io.write_byte(0xfe_u8)
    write_fixed_int(io, 0, 2)
    write_fixed_int(io, 2, 2)
    io.to_slice
  end

  private def err_packet(code : UInt16 = @error_code, message : String = @error_message) : Bytes
    io = IO::Memory.new
    io.write_byte(0xff_u8)
    write_fixed_int(io, code.to_i, 2) # error code
    io.write_byte('#'.ord.to_u8)      # SQL-state marker
    io << "HY000"                     # SQL state
    io << message                     # message runs to the end of the packet
    io.to_slice
  end

  private def data_row(text : Bool, value : Int32) : Bytes
    io = IO::Memory.new
    if text
      write_lenenc_string(io, value.to_s)
    else
      io.write_byte(0x00_u8)        # binary row packet header
      io.write_byte(0x00_u8)        # null bitmap for one column, no nulls
      write_fixed_int(io, value, 4) # LONG value, little-endian
    end
    io.to_slice
  end

  private def clean_row(text : Bool) : Bytes
    io = IO::Memory.new
    if text
      write_lenenc_string(io, "reused")
    else
      io.write_byte(0x00_u8)
      io.write_byte(0x00_u8)
      write_fixed_int(io, 123, 4)
    end
    io.to_slice
  end

  # ----- encoders -------------------------------------------------------------

  private def write_fixed_int(io : IO, value : Int, byte_count : Int32) : Nil
    byte_count.times do |offset|
      io.write_byte(((value >> (offset * 8)) & 0xff).to_u8)
    end
  end

  private def write_lenenc_string(io : IO, value : String) : Nil
    bytes = value.to_slice
    io.write_byte(bytes.size.to_u8) # every string here is shorter than 251 bytes
    io.write(bytes)
  end
end
