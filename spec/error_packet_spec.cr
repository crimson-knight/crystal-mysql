require "./spec_helper"
require "./support/scripted_mysql_server"

# These specs need no real MySQL: a `ScriptedMysqlServer` crafts the wire bytes,
# so they run anywhere and are the deterministic proof for the mid-stream ERR
# packet fault. The real-server corroboration (MAX_EXECUTION_TIME and KILL QUERY
# against MySQL 8.4 and 9.7) lives in the probe harness.

# Raised when an operation does not finish in time — the signature of the old
# bug, where `move_next` read a packet the server would never send.
class HangError < Exception
end

# Runs *block* in its own fiber and waits up to *timeout*. Returns the block's
# value, re-raises whatever the block raised, or raises `HangError` if neither
# happened in time (so a hang fails the example instead of freezing the run).
def within(timeout : Time::Span, &block : -> T) forall T
  values = Channel(T).new(1)
  errors = Channel(Exception).new(1)

  spawn(name: "scripted-op") do
    begin
      values.send(block.call)
    rescue raised_error
      errors.send(raised_error)
    end
  end

  select
  when value = values.receive
    value
  when raised_error = errors.receive
    raise raised_error
  when timeout(timeout)
    raise HangError.new("operation did not finish within #{timeout}; the move_next read never returned")
  end
end

OPERATION_DEADLINE = 8.seconds
TIMEOUT_CODE       = 3024_u16
TIMEOUT_MESSAGE    = "Query execution was interrupted, maximum statement execution time exceeded"

private def with_scripted_server(
  kind : Symbol,
  rows_before_error : Int32,
  ending : ScriptedMysqlServer::Ending = ScriptedMysqlServer::Ending::Error,
  *,
  long_value : String = "abc",
  &
)
  server = ScriptedMysqlServer.new(kind, rows_before_error, TIMEOUT_CODE, TIMEOUT_MESSAGE, ending, long_value)
  database = DB.open(server.url)
  begin
    yield database, server
  ensure
    database.close rescue nil
    server.stop
  end
end

# Drives a query of *kind* and reads every row until the stream ends. Counts each
# row read in *rows_read_counter*, which keeps its count when a read raises.
private def read_all_rows(database : DB::Database, kind : Symbol, rows_read_counter : Array(Int32)) : Nil
  reader = ->(result_set : DB::ResultSet) do
    while result_set.move_next
      result_set.read
      rows_read_counter[0] += 1
    end
  end

  if kind == :text
    database.unprepared.query("SELECT trap") { |result_set| reader.call(result_set) }
  else
    database.query("SELECT trap") { |result_set| reader.call(result_set) }
  end
end

describe "a mid-stream MySQL ERR packet (first byte 0xFF)" do
  {% for kind in [:text, :prepared] %}
    context {{ kind.id.stringify }} do
      [0, 1, 1000].each do |rows_before_error|
        it "reading on raises the server's error after #{rows_before_error} rows, with no hang" do
          with_scripted_server({{ kind }}, rows_before_error) do |database, _server|
            rows_read_counter = [0]
            error = expect_raises(MySql::Connection::PacketError, /Error 3024/) do
              within(OPERATION_DEADLINE) do
                read_all_rows(database, {{ kind }}, rows_read_counter)
              end
            end

            rows_read_counter[0].should eq(rows_before_error)
            error.code.should eq(TIMEOUT_CODE)
            error.message.not_nil!.should contain("maximum statement execution time")
          end
        end
      end

      it "closing early (after one row) raises the server's error on close, with no hang" do
        with_scripted_server({{ kind }}, 5) do |database, _server|
          error = expect_raises(MySql::Connection::PacketError, /Error 3024/) do
            within(OPERATION_DEADLINE) do
              if {{ kind }} == :text
                database.unprepared.query("SELECT trap") do |result_set|
                  result_set.move_next
                  result_set.read
                end
              else
                database.query("SELECT trap") do |result_set|
                  result_set.move_next
                  result_set.read
                end
              end
            end
          end

          error.code.should eq(TIMEOUT_CODE)
        end
      end

      it "leaves the connection usable after reading on into the error" do
        with_scripted_server({{ kind }}, 3) do |database, _server|
          rows_read_counter = [0]
          expect_raises(MySql::Connection::PacketError) do
            within(OPERATION_DEADLINE) do
              read_all_rows(database, {{ kind }}, rows_read_counter)
            end
          end

          within(OPERATION_DEADLINE) do
            database.unprepared.scalar("SELECT reuse")
          end.should eq("reused")
        end
      end

      it "leaves the connection usable after closing early into the error" do
        with_scripted_server({{ kind }}, 5) do |database, _server|
          expect_raises(MySql::Connection::PacketError) do
            within(OPERATION_DEADLINE) do
              if {{ kind }} == :text
                database.unprepared.query("SELECT trap") { |result_set| result_set.move_next; result_set.read }
              else
                database.query("SELECT trap") { |result_set| result_set.move_next; result_set.read }
              end
            end
          end

          within(OPERATION_DEADLINE) do
            database.unprepared.scalar("SELECT reuse")
          end.should eq("reused")
        end
      end
    end
  {% end %}

  it "closing the errored result a second time is a no-op and does not release the connection again" do
    # A second release with the default max_idle_pool_size of 1 would close the
    # live connection, forcing the pool to open a new one; the scripted server
    # counts connections, so a stable count of 1 proves the single release.
    with_scripted_server(:text, 5) do |database, server|
      database.using_connection do |connection|
        result_set = connection.unprepared.query("SELECT trap")
        result_set.move_next
        result_set.read

        expect_raises(MySql::Connection::PacketError, /Error 3024/) do
          within(OPERATION_DEADLINE) { result_set.close }
        end

        # The second close must not raise and must not release the connection again.
        within(OPERATION_DEADLINE) { result_set.close }
      end

      within(OPERATION_DEADLINE) do
        database.unprepared.scalar("SELECT reuse")
      end.should eq("reused")

      server.connections_accepted.should eq(1)
    end
  end
end

describe "a text row whose first value begins with 0xFE" do
  it "reads the long-value row as data, not as the end of the result" do
    # The first column value uses the 8-byte length-encoded form, so the row
    # packet opens with 0xFE — the same first byte as an EOF packet. A reader
    # that keys only on the first byte stops early and returns no rows.
    with_scripted_server(:text, 0, ScriptedMysqlServer::Ending::LongValueBeforeEof) do |database, _server|
      values = [] of String
      within(OPERATION_DEADLINE) do
        database.unprepared.query("SELECT long_value") do |result_set|
          while result_set.move_next
            values << result_set.read.as(String)
          end
        end
      end

      values.should eq(["abc"])
    end
  end

  it "reads a 0xFE row of exactly nine bytes (one past the EOF size) as data, not the end" do
    # An EOF packet is under nine bytes; a 0xFE value length of zero makes a
    # nine-byte packet (1 marker + 8 length). Nine is the boundary: it must be
    # read as a data row whose value is the empty string, not as the end.
    with_scripted_server(:text, 0, ScriptedMysqlServer::Ending::LongValueBeforeEof, long_value: "") do |database, _server|
      values = [] of String
      within(OPERATION_DEADLINE) do
        database.unprepared.query("SELECT long_value") do |result_set|
          while result_set.move_next
            values << result_set.read.as(String)
          end
        end
      end

      values.should eq([""])
    end
  end
end

describe "an ERR packet before any rows" do
  it "still raises the server's error (the pre-existing header-255 path, unchanged)" do
    # The scripted server sends the ERR packet in place of the column-count
    # packet, so the error surfaces from the statement, before any result set.
    with_scripted_server(:text, 0) do |database, _server|
      error = expect_raises(MySql::Connection::PacketError, /Error 3024/) do
        within(OPERATION_DEADLINE) do
          database.unprepared.query("SELECT trap") { |result_set| result_set.move_next }
        end
      end

      error.code.should eq(TIMEOUT_CODE)
    end
  end
end
