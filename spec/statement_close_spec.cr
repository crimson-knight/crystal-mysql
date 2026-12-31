require "./spec_helper"
require "./support/scripted_mysql_server"
require "./support/slow_relay"

COM_QUIT         = 0x01_u8
COM_QUERY        = 0x03_u8
COM_PING         = 0x0e_u8
COM_STMT_PREPARE = 0x16_u8
COM_STMT_EXECUTE = 0x17_u8
COM_STMT_CLOSE   = 0x19_u8

# The query that counts the statements the server holds for *connection*.
private def held_by(connection : DB::Connection) : String
  thread_id = connection.unprepared.scalar("SELECT PS_CURRENT_THREAD_ID()")
  "SELECT COUNT(*) FROM performance_schema.prepared_statements_instances WHERE OWNER_THREAD_ID = #{thread_id}"
end

# A library may refuse commands by reopening `#write_packet`, as Grant does in a
# transaction that the server has rolled back.
class MySql::Connection
  property? refuses_after_error : Bool = false
  @has_failed_command = false

  def write_packet(seq = 0, &)
    raise "The command was not sent" if @has_failed_command
    previous_def(seq) { |packet| yield packet }
  end

  def handle_err_packet(packet)
    @has_failed_command = refuses_after_error?
    previous_def
  end
end

# Waits until the block is true. Fails with *sentence* after five seconds.
private def wait_until(sentence : String, &) : Nil
  deadline = Time.instant + 5.seconds
  until yield
    fail "#{sentence} after five seconds" if Time.instant > deadline
    sleep 0.1.milliseconds
  end
end

private def end_from_the_server(connection : DB::Connection) : Nil
  id = connection.unprepared.scalar("SELECT CONNECTION_ID()")
  DB.connect db_url do |other|
    other.unprepared.exec("KILL #{id}")
    count = "SELECT COUNT(*) FROM performance_schema.threads WHERE PROCESSLIST_ID = #{id}"
    wait_until("The server still has the connection") { other.unprepared.scalar(count) == 0 }
  end
end

# Writes until the connection refuses. How long that takes after the server's
# end depends on the operating system and on what stands between the two.
private def write_until_refused(connection : DB::Connection) : Nil
  connection = connection.as(MySql::Connection)
  wait_until("The connection still takes packets") do
    connection.send_packet(&.write_byte(COM_PING))
    false
  rescue IO::Error | Beryl::Error
    true
  end
  connection.closed?.should be_false
end

# The same below TLS, so that Beryl has not seen a failure yet.
private def write_until_refused_below_tls(connection : DB::Connection) : Nil
  tcp = connection.as(MySql::Connection).@socket.as(Beryl::TLS::Socket).io
  wait_until("The socket still takes bytes") do
    tcp.write_byte(0_u8)
    tcp.flush
    false
  rescue IO::Error
    true
  end
end

# The two ways to a server: straight, and through a relay that notices the end
# of a connection late.
WAYS = {"straight", "through a slow relay"}

# Yields the host and port that lead to *host* and *port* on that *way*.
private def on_the_way(way : String, host : String, port : Int32, stays_open = 300.milliseconds, &) : Nil
  return yield "#{host}:#{port}" if way == "straight"
  relay = SlowRelay.new(host, port, stays_open)
  begin
    yield "127.0.0.1:#{relay.port}"
  ensure
    relay.stop
  end
end

private def with_tls_connection(way : String, stays_open = 300.milliseconds, &) : Nil
  server = URI.parse("mysql://#{database_host}")
  on_the_way(way, server.host || "localhost", server.port || 3306, stays_open) do |address|
    DB.connect("mysql://root@#{address}?ssl-mode=required") { |cnn| yield cnn }
  end
end

# Linux holds an acknowledgment back for at least this long. With Nagle's
# algorithm, a command after a close waits for that.
SHORTEST_DELAY_ON_LINUX = 40.milliseconds

# Each run prepares, executes and closes a statement, so from the second run on
# the first command follows a close. The fastest one says whether a wait is part
# of every run: a busy machine makes some runs slow, not all fifty.
private def fastest_run_after_a_close(connection : DB::Connection) : Time::Span
  connection.scalar("SELECT 1")
  Array.new(50) { Time.measure { connection.scalar("SELECT 1") } }.min
end

private def tcp_nodelay_of(connection : DB::Connection) : Bool
  socket = connection.as(MySql::Connection).@socket
  socket = socket.io if socket.is_a?(MySql::TLS::Socket)
  socket.as(TCPSocket).tcp_nodelay?
end

private def with_scripted_server(statement_id : UInt32 = 1_u32, &)
  server = ScriptedMysqlServer.new(:none, 0, statement_id: statement_id)
  yield server
ensure
  server.try &.stop
end

# The commands the server has seen, once there are *count* of them.
private def commands_after(server : ScriptedMysqlServer, count : Int32) : Array(UInt8)
  wait_until("The server has not seen #{count} commands") { server.list_of_commands.size >= count }
  server.list_of_commands
end

# Takes the steps of *order* and returns the commands that the rules ask for,
# up to the end of the connection.
private def follow(order, cached : Bool, session : DB::Connection | DB::Database) : Array(UInt8)
  statements = [] of DB::Statement
  cached_sql = Set(String).new
  expected = [] of UInt8
  order.each_with_index do |step, index|
    on_connection(session) do |cnn|
      statement = step == :close_last ? statements.last? : statements.first?
      case step
      when :prepare
        next if cnn.closed?
        statements << cnn.prepared("SELECT #{index}")
        expected << COM_STMT_PREPARE
        cached_sql << "SELECT #{index}" if cached
      when :use_first_sql
        next if cnn.closed? || statement.nil?
        cnn.scalar(statement.command).should eq(123)
        expected << COM_STMT_PREPARE unless cached_sql.includes?(statement.command)
        expected << COM_STMT_EXECUTE
        cached ? cached_sql << statement.command : expected << COM_STMT_CLOSE
      when :run_first
        next if cnn.closed? || statement.nil?
        statement.scalar.should eq(123)
        expected << COM_STMT_PREPARE if statement.closed?
        expected << COM_STMT_EXECUTE
        expected << COM_STMT_CLOSE if statement.closed?
      when :close_connection
        expected << COM_QUIT unless cnn.closed?
        cnn.close
      else
        next unless statement
        unless statement.closed? || cnn.closed?
          expected << COM_STMT_CLOSE
          cached_sql.delete(statement.command)
        end
        statement.close
        statement.closed?.should be_true
      end
    end
  end
  expected << COM_QUIT unless expected.last? == COM_QUIT
  expected
end

private def on_connection(session : DB::Connection | DB::Database, &) : Nil
  if session.is_a?(DB::Database)
    session.using_connection { |cnn| yield cnn }
  else
    yield session
  end
end

describe MySql::Statement do
  describe "#close" do
    it "frees the statement on the server, and the next command reads its own answer" do
      DB.connect db_url do |cnn|
        count = held_by(cnn)
        first = cnn.prepared("SELECT 1")
        second = cnn.prepared("SELECT 2")
        cnn.unprepared.scalar(count).should eq(2)

        first.close
        second.scalar.should eq(2)
        cnn.unprepared.scalar(count).should eq(1)
        second.close
        cnn.unprepared.scalar(count).should eq(0)
        cnn.scalar("SELECT 3").should eq(3)
      end
    end

    it "keeps every row of a result set that is half read, its own and another statement's" do
      with_db "crystal_mysql_test" do |db|
        db.unprepared.exec "create table numbers (n int, filler varchar(1000))"
        db.unprepared.exec "insert into numbers with recursive s as (select 1 n union all select n + 1 from s where n < 1000) select n, repeat('x', 1000) from s"

        db.using_connection do |cnn|
          other = cnn.prepared("SELECT 1")
          reading = cnn.prepared("SELECT n, filler FROM numbers ORDER BY n")
          rows = [] of Int32
          reading.query do |rs|
            rs.each do
              rows << rs.read(Int32)
              other.close if rows.size == 1
              reading.close if rows.size == 2
            end
          end

          rows.should eq((1..1000).to_a)
          cnn.unprepared.scalar(held_by(cnn)).should eq(0)
          cnn.scalar("SELECT 3").should eq(3)
        end
      end
    end

    it "has nothing to close after a statement the server refused" do
      DB.connect db_url do |cnn|
        expect_raises(MySql::Connection::PacketError, /Error 1064: You have an error in your SQL syntax/) do
          cnn.prepared("SELEC 1")
        end

        cnn.unprepared.scalar(held_by(cnn)).should eq(0)
        cnn.scalar("SELECT 1").should eq(1)
      end
    end

    it "sends the statement's id once, also when closed twice" do
      [1_u32, UInt32::MAX].each do |statement_id|
        with_scripted_server(statement_id) do |server|
          DB.connect server.url do |cnn|
            statement = cnn.prepared("SELECT 1")
            2.times { statement.close }
            statement.closed?.should be_true
            cnn.unprepared.scalar("SELECT reuse").should eq("reused")
          end
          commands_after(server, 4).should eq([COM_STMT_PREPARE, COM_STMT_CLOSE, COM_QUERY, COM_QUIT])
          server.list_of_closed_statement_ids.should eq([statement_id])
        end
      end
    end

    it "sends nothing once its connection is closed" do
      with_scripted_server do |server|
        cnn = DB.connect(server.url)
        cached = cnn.prepared("SELECT 1")
        cnn.close
        cached.closed?.should be_true
        cached.close

        # The quit packet frees every statement of the connection.
        commands_after(server, 2).should eq([COM_STMT_PREPARE, COM_QUIT])
      end
    end

    it "lets the same SQL run again, on its connection and through the pool" do
      DB.open "#{db_url}&max_pool_size=1" do |db|
        db.using_connection do |cnn|
          statement = cnn.prepared("SELECT 5")
          statement.close
          cnn.scalar("SELECT 5").should eq(5)
          cnn.prepared("SELECT 5").should_not be(statement)
          cnn.unprepared.scalar(held_by(cnn)).should eq(1)

          statement.scalar.should eq(5)
          cnn.unprepared.scalar(held_by(cnn)).should eq(1)
          cnn.prepared("SELECT 5").close
        end
        2.times { db.scalar("SELECT 5").should eq(5) }
      end
    end

    [1, 5, 9].each do |count|
      it "runs a closed statement again with other values, #{count} parameters" do
        sum = Array.new(count, "COALESCE(?, 0)").join(" + ")
        DB.connect db_url do |cnn|
          statement = cnn.prepared("SELECT CAST(#{sum} AS SIGNED)")
          first = Array.new(count) { |index| index.as(DB::Any) }
          first[0] = 1000
          statement.scalar(args: first).should eq(1000 + first[1..].sum(&.as(Int32)))
          statement.close

          [first.reverse, first.map { nil.as(DB::Any) }, first].each do |values|
            statement.scalar(args: values).should eq(values.compact.sum(&.as(Int32)))
          end
          cnn.unprepared.scalar(held_by(cnn)).should eq(0)
        end
      end
    end

    {"plain" => "disabled", "with TLS" => "required"}.each do |name, mode|
      it "lets the next command go out at once, #{name}" do
        DB.connect "#{db_url}&ssl-mode=#{mode}&prepared_statements_cache=false" do |cnn|
          tcp_nodelay_of(cnn).should be_true
          fastest_run_after_a_close(cnn).should be < SHORTEST_DELAY_ON_LINUX / 2
        end
      end
    end

    it "leaves another statement of the same SQL in the cache" do
      DB.connect db_url do |cnn|
        cached = cnn.prepared("SELECT 1")
        MySql::Statement.new(cnn, "SELECT 1").close
        cnn.prepared("SELECT 1").same?(cached).should be_true
        cnn.unprepared.scalar(held_by(cnn)).should eq(1)
      end
    end

    # Rules:
    # - A statement is freed once. Its SQL is then prepared again when it is used.
    # - A closed statement that is run again is prepared for that run and freed after it.
    # - Without a cache, a query frees its statement.
    # - A closed connection sends nothing, and the quit packet frees what is still open.
    [{"a connection", true}, {"a connection", false}, {"a pool", true}, {"a pool", false}].each do |place, cached|
      it "sends exactly what every order of four steps on #{place} asks for, #{cached ? "with" : "without"} a cache" do
        steps = [:prepare, :use_first_sql, :run_first, :close_first, :close_last]
        # A pool opens another connection in place of a closed one.
        steps << :close_connection if place == "a connection"
        with_scripted_server do |server|
          url = "#{server.url}&max_pool_size=1&prepared_statements_cache=#{cached}"
          Indexable.each_cartesian(Array.new(4) { steps }) do |order|
            server.list_of_commands.clear
            if place == "a pool"
              expected = DB.open(url) { |db| follow(order, cached, db) }
            else
              expected = DB.connect(url) { |cnn| follow(order, cached, cnn) }
            end
            commands_after(server, expected.size).should eq(expected)
          end
        end
      end
    end

    WAYS.each do |way|
      it "raises nothing when the server has ended the connection, and closes that connection, #{way}" do
        with_scripted_server do |server|
          on_the_way(way, "127.0.0.1", server.port) do |address|
            cnn = DB.connect("mysql://root@#{address}/?ssl-mode=disabled")
            statement = cnn.prepared("SELECT 1")
            server.hang_up
            write_until_refused(cnn)

            statement.close
            statement.closed?.should be_true
            cnn.closed?.should be_true
            expect_raises(DB::ConnectionLost) { cnn.unprepared.scalar("SELECT 2") }
          end
        end
      end

      it "raises nothing over TLS either, where Beryl refuses to write after a failure, #{way}" do
        with_tls_connection(way) do |cnn|
          statement = cnn.prepared("SELECT 1")
          end_from_the_server(cnn)
          write_until_refused(cnn)
          expect_raises(Beryl::Error) { cnn.as(MySql::Connection).send_packet(&.write_byte(COM_PING)) }

          statement.close
          cnn.closed?.should be_true
        end
      end

      it "reports a lost connection when Beryl refuses the next command, #{way}" do
        with_tls_connection(way) do |cnn|
          end_from_the_server(cnn)
          write_until_refused(cnn)

          error = expect_raises(DB::ConnectionLost) { cnn.unprepared.scalar("SELECT 4") }
          error.cause.should be_a(Beryl::Error)
        end
      end

      it "reports a lost connection when the socket below TLS refuses the next command, #{way}" do
        with_tls_connection(way) do |cnn|
          end_from_the_server(cnn)
          write_until_refused_below_tls(cnn)

          error = expect_raises(DB::ConnectionLost) { cnn.unprepared.scalar("SELECT 4") }
          error.cause.should be_a(IO::Error)
        end
      end
    end

    it "reports a lost connection over TLS when the answer to the next command is the end of the stream" do
      # The relay takes the command, and nobody answers it.
      with_tls_connection("through a slow relay", stays_open: 1.minute) do |cnn|
        end_from_the_server(cnn)

        error = expect_raises(DB::ConnectionLost) { cnn.unprepared.scalar("SELECT 4") }
        error.cause.should be_a(IO::EOFError)
      end
    end

    it "is left to the cache for a statement that a pool runs again" do
      with_scripted_server do |server|
        DB.open server.url do |db|
          2.times { db.scalar("SELECT 1").should eq(123) }
        end
        commands_after(server, 4).should eq([COM_STMT_PREPARE, COM_STMT_EXECUTE, COM_STMT_EXECUTE, COM_QUIT])
      end
    end

    WAYS.each do |way|
      it "reports a lost connection to the next command, whatever its kind, #{way}" do
        list_of_commands = [
          ->(_cnn : DB::Connection, statement : DB::Statement) { statement.scalar },
          ->(cnn : DB::Connection, _statement : DB::Statement) { cnn.prepared("SELECT 3").scalar },
          ->(cnn : DB::Connection, _statement : DB::Statement) { cnn.unprepared.scalar("SELECT 3") },
        ]
        with_scripted_server do |server|
          on_the_way(way, "127.0.0.1", server.port) do |address|
            list_of_commands.each do |command|
              cnn = DB.connect("mysql://root@#{address}/?ssl-mode=disabled")
              statement = cnn.prepared("SELECT 1")
              server.hang_up
              write_until_refused(cnn)

              error = expect_raises(DB::ConnectionLost) { command.call(cnn, statement) }
              error.cause.should be_a(IO::Error)
              cnn.close
            end
          end
        end
      end
    end
  end

  describe "with prepared_statements_cache=false" do
    it "is closed after a query, an exec and a failed one, on a connection and on a pool" do
      with_db "crystal_mysql_test", "prepared_statements_cache=false" do |db|
        db.exec "create table numbers (n int primary key)"
        count = db.using_connection { |cnn| held_by(cnn) }

        [db, db.checkout].each do |session|
          session.exec "delete from numbers"
          session.exec "insert into numbers (n) values (?)", 1
          expect_raises(MySql::Connection::PacketError, /Error 1062: Duplicate entry/) do
            session.exec "insert into numbers (n) values (?)", 1
          end
          expect_raises(MySql::Connection::PacketError, /Error 1242: Subquery returns more than 1 row/) do
            session.query_all "select (select 1 union select 2) from numbers", as: Int64
          end
          session.scalar("select n from numbers where n = ?", 1).should eq(1)
          session.unprepared.scalar(count).should eq(0)
          session.release if session.is_a?(DB::Connection)
        end
      end
    end

    it "goes to the server when a library refuses every command, and the app sees the server's error" do
      DB.connect "#{db_url}&prepared_statements_cache=false" do |cnn|
        count = held_by(cnn)
        cnn.as(MySql::Connection).refuses_after_error = true
        expect_raises(MySql::Connection::PacketError, /Error 1242: Subquery returns more than 1 row/) do
          cnn.exec "do (select 1 union select 2)"
        end
        # The close has no answer, so another connection may ask before it has arrived.
        DB.connect db_url do |other|
          wait_until("The server still holds the statement") { other.unprepared.scalar(count) == 0 }
        end
      end
    end

    it "is closed before its connection leaves" do
      with_scripted_server do |server|
        # A pool without idle connections closes a connection that comes back.
        DB.open "#{server.url}&prepared_statements_cache=false&max_idle_pool_size=0" do |db|
          # crystal-db closes the statement of a result set by itself, so this is an exec.
          db.exec("DO 1")
          commands_after(server, 4).should eq([COM_STMT_PREPARE, COM_STMT_EXECUTE, COM_STMT_CLOSE, COM_QUIT])
        end
      end
    end

    it "runs a built statement twice, each time freed after its use" do
      DB.connect "#{db_url}&prepared_statements_cache=false" do |cnn|
        statement = cnn.build("SELECT ?")
        [4, 5].each do |value|
          statement.scalar(value).should eq(value)
          cnn.unprepared.scalar(held_by(cnn)).should eq(0)
        end
      end
    end

    it "stays until the end of a held connection when a `prepared` call of it made the statement" do
      list_of_calls = [
        ->(cnn : DB::Connection) { cnn.prepared.exec("DO 1"); nil },
        ->(cnn : DB::Connection) { cnn.prepared.scalar("SELECT 1"); nil },
        ->(cnn : DB::Connection) { cnn.prepared.query("SELECT 1", &.move_next); nil },
        ->(cnn : DB::Connection) { cnn.prepared.query_one("SELECT 1", as: Int64); nil },
        ->(cnn : DB::Connection) { cnn.prepared.query_all("SELECT 1", as: Int64); nil },
      ]
      DB.connect "#{db_url}&prepared_statements_cache=false" do |cnn|
        list_of_calls.each_with_index(1) do |call, held|
          call.call(cnn)
          cnn.unprepared.scalar(held_by(cnn)).should eq(held)
        end
      end
    end

    it "stays open while its maker can still use it" do
      DB.open "#{db_url}&prepared_statements_cache=false" do |db|
        DB.connect "#{db_url}&prepared_statements_cache=false" do |single|
          [single, db.checkout].each do |cnn|
            statement = cnn.prepared("SELECT 1")
            2.times { statement.scalar.should eq(1) }
            cnn.unprepared.scalar(held_by(cnn)).should eq(1)
            statement.close
            cnn.unprepared.scalar(held_by(cnn)).should eq(0)
          end
        end
      end
    end

    WAYS.each do |way|
      it "lets the pool answer on a new connection when the server ended the old one before the close, #{way}" do
        with_scripted_server do |server|
          on_the_way(way, "127.0.0.1", server.port) do |address|
            DB.open "mysql://root@#{address}/?ssl-mode=disabled&prepared_statements_cache=false" do |db|
              rs = db.query("SELECT 1")
              rs.move_next.should be_true
              server.hang_up
              write_until_refused(rs.statement.connection)
              rs.close

              db.scalar("SELECT 1").should eq(123)
              server.connections_accepted.should eq(2)
            end
          end
        end
      end
    end
  end
end
