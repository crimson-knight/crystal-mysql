require "bit_array"

class MySql::ResultSet < DB::ResultSet
  getter columns

  @conn : MySql::Connection
  @row_packet : MySql::ReadPacket?
  @header : UInt8
  @null_bitmap_slice : Bytes

  def initialize(statement, column_count)
    super(statement)
    @conn = statement.connection.as(MySql::Connection)

    columns = @columns = [] of ColumnSpec
    @conn.read_column_definitions(columns, column_count)

    @column_index = 0 # next column index to return
    @null_bitmap = BitArray.new(columns.size + 2)
    @null_bitmap_slice = @null_bitmap.to_slice

    @header = 0u8
    @eof_reached = false
    @connection_released = false
  end

  def do_close
    while move_next
    end

    if row_packet = @row_packet
      row_packet.discard
    end
  ensure
    # Release the connection exactly once. A close before the rows were drained
    # re-raises the server's mid-stream error out of the loop above, so
    # DB::Disposable never marks the result closed and may call #do_close again;
    # releasing a second time would return the live connection to the pool twice.
    super unless @connection_released
    @connection_released = true
  end

  def move_next : Bool
    return false if @eof_reached

    # skip previous row_packet
    if row_packet = @row_packet
      row_packet.discard
    end

    @row_packet = row_packet = @conn.build_read_packet

    @header = row_packet.read_byte!

    # A mid-stream ERR packet (0xFF) ends the command (for example a statement
    # timeout or KILL QUERY). Mark the result ended first so #do_close returns at
    # once, then raise the server's error instead of reading a row packet that
    # the server will never send.
    if @header == 0xff
      @eof_reached = true
      @conn.handle_err_packet(row_packet)
    end

    # EOF packet: 0xFE in a short (< 9 byte) packet. A binary protocol row always
    # begins with 0x00, so 0xFE is unambiguous here; the length check keeps the
    # rule identical to the text result set.
    if @header == 0xfe && row_packet.length < 9
      @eof_reached = true
      return false
    end

    @column_index = 0
    row_packet.read_fully(@null_bitmap_slice)
    return true
  end

  def column_count : Int32
    @columns.size
  end

  def column_name(index : Int32) : String
    @columns[index].name
  end

  protected def mysql_read(&)
    row_packet = @row_packet.not_nil!

    is_nil = @null_bitmap[@column_index + 2]
    col = @column_index
    @column_index += 1
    if is_nil
      nil
    else
      column = @columns[col]
      yield row_packet, column
    end
  end

  def next_column_index : Int32
    @column_index
  end

  def read
    mysql_read do |row_packet, column|
      val = column.column_type.read(row_packet)

      # http://dev.mysql.com/doc/internals/en/character-set.html
      if val.is_a?(Slice(UInt8)) && column.character_set != 63
        ::String.new(val)
      else
        val
      end
    end
  end

  def read(t : UUID.class)
    read(UUID?).as(UUID)
  end

  def read(t : (UUID | Nil).class)
    mysql_read do |row_packet, column|
      if column.flags.bits_set?(128)
        data = row_packet.read_blob
        # Check if binary flag is set
        # https://dev.mysql.com/doc/dev/mysql-server/latest/group__group__cs__column__definition__flags.html#gaf74577f0e38eed5616a090965aeac323
        UUID.new data
      else
        data = column.column_type.read(row_packet)
        raise ::DB::Error.new("The column #{column.name} of type #{column.column_type} returns a #{data.class} and can't be read as UUID")
      end
    end
  end

  def read(t : Bool.class)
    MySql::Type.from_mysql(read.as(Int::Signed))
  end

  def read(t : (Bool | Nil).class)
    if v = read.as(Int::Signed?)
      MySql::Type.from_mysql(v)
    else
      nil
    end
  end
end
