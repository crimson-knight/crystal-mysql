require "./spec_helper"
require "./support/scripted_mysql_server"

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

private def end_from_the_server(connection : DB::Connection) : Nil
  id = connection.unprepared.scalar("SELECT CONNECTION_ID()")
  DB.connect(db_url, &.unprepared.exec("KILL #{id}"))
  sleep 50.milliseconds # until the end of the connection has arrived
end

private def with_scripted_server(statement_id : UInt32 = 1_u32, &)
  server = ScriptedMysqlServer.new(:none, 0, statement_id: statement_id)
  yield server
ensure
  server.try &.stop
end

# Waits until the server has seen *count* commands, at most two seconds.
private def commands_after(server : ScriptedMysqlServer, count : Int32) : Array(UInt8)
  20_000.times do
    break if server.list_of_commands.size >= count
    sleep 0.1.milliseconds
  end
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

    it "raises nothing when the server has ended the connection, and closes that connection" do
      with_scripted_server do |server|
        cnn = DB.connect(server.url)
        statements = (1..3).map { |i| cnn.prepared("SELECT #{i}") }
        server.hang_up

        statements.each do |statement|
          statement.close
          statement.closed?.should be_true
          sleep 20.milliseconds # until the refusal of the packet has arrived
        end
        cnn.closed?.should be_true
      end
    end

    it "raises nothing over TLS either, where Beryl refuses to write after a failure" do
      DB.connect "#{db_url}&ssl-mode=required" do |cnn|
        cnn = cnn.as(MySql::Connection)
        statement = cnn.prepared("SELECT 1")
        end_from_the_server(cnn)
        expect_raises(IO::Error) do
          3.times do
            cnn.send_packet(&.write_byte(COM_PING))
            sleep 20.milliseconds # until the refusal of the packet has arrived
          end
        end
        cnn.closed?.should be_false

        statement.close
        cnn.closed?.should be_true
      end
    end

    it "reports a lost connection to the next command over TLS" do
      DB.connect "#{db_url}&ssl-mode=required" do |cnn|
        statements = (1..3).map { |i| cnn.prepared("SELECT #{i}") }
        end_from_the_server(cnn)
        statements.each do |statement|
          statement.close
          sleep 20.milliseconds # until the refusal of the packet has arrived
        end

        error = expect_raises(DB::ConnectionLost) { cnn.unprepared.scalar("SELECT 4") }
        error.cause.should be_a(Beryl::Error)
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

    it "reports a lost connection to the next command, whatever its kind" do
      with_scripted_server do |server|
        list_of_commands = [
          ->(_cnn : DB::Connection, statement : DB::Statement) { statement.scalar },
          ->(cnn : DB::Connection, _statement : DB::Statement) { cnn.prepared("SELECT 3").scalar },
          ->(cnn : DB::Connection, _statement : DB::Statement) { cnn.unprepared.scalar("SELECT 3") },
        ]
        list_of_commands.each do |command|
          cnn = DB.connect(server.url)
          dropped, kept = cnn.prepared("SELECT 1"), cnn.prepared("SELECT 2")
          server.hang_up
          dropped.close
          sleep 20.milliseconds # until the refusal of the packet has arrived

          error = expect_raises(DB::ConnectionLost) { command.call(cnn, kept) }
          error.cause.should be_a(IO::Error)
          cnn.close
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
        DB.connect(db_url, &.unprepared.scalar(count)).should eq(0)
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

    it "lets the pool answer on a new connection when the server ended the old one before the close" do
      with_scripted_server do |server|
        DB.open "#{server.url}&prepared_statements_cache=false" do |db|
          rs = db.query("SELECT 1")
          rs.move_next.should be_true
          server.hang_up
          rs.close
          sleep 20.milliseconds # until the refusal of the packet has arrived

          db.scalar("SELECT 1").should eq(123)
          server.connections_accepted.should eq(2)
        end
      end
    end
  end
end
