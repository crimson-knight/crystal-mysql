require "./spec_helper"
require "./support/scripted_mysql_server"

COM_QUIT         = 0x01_u8
COM_QUERY        = 0x03_u8
COM_STMT_PREPARE = 0x16_u8
COM_STMT_EXECUTE = 0x17_u8
COM_STMT_CLOSE   = 0x19_u8

# The query that counts the statements the server holds for *connection*.
private def held_by(connection : DB::Connection) : String
  thread_id = connection.unprepared.scalar("SELECT PS_CURRENT_THREAD_ID()")
  "SELECT COUNT(*) FROM performance_schema.prepared_statements_instances WHERE OWNER_THREAD_ID = #{thread_id}"
end

private def with_scripted_server(statement_id : UInt32 = 1_u32, &)
  server = ScriptedMysqlServer.new(:none, 0, statement_id: statement_id)
  yield server
ensure
  server.try &.stop
end

# Waits until the server has seen *count* commands, at most two seconds.
private def commands_after(server : ScriptedMysqlServer, count : Int32) : Array(UInt8)
  2000.times do
    break if server.list_of_commands.size >= count
    sleep 1.millisecond
  end
  server.list_of_commands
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

    # Rules: an open statement is freed once, a closed one sends nothing, a closed
    # connection sends nothing, and the quit packet frees what is still open.
    it "sends exactly what every order of four steps asks for" do
      steps = {:prepare, :query, :close_first, :close_last, :close_connection}
      with_scripted_server do |server|
        Indexable.each_cartesian(Array.new(4) { steps }) do |order|
          cnn = DB.connect(server.url)
          statements = [] of DB::Statement
          expected = [] of UInt8
          order.each_with_index do |step, index|
            next if expected.last? == COM_QUIT && !step.in?(:close_first, :close_last)
            case step
            when :prepare
              statements << cnn.prepared("SELECT #{index}")
              expected << COM_STMT_PREPARE
            when :query
              cnn.unprepared.scalar("SELECT reuse").should eq("reused")
              expected << COM_QUERY
            when :close_connection
              cnn.close
              expected << COM_QUIT
            else
              next unless statement = step == :close_first ? statements.first? : statements.last?
              expected << COM_STMT_CLOSE unless statement.closed?
              statement.close
              statement.closed?.should be_true
            end
          end
          cnn.close
          expected << COM_QUIT unless expected.last? == COM_QUIT

          commands_after(server, expected.size).should eq(expected)
          server.list_of_commands.clear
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

          expect_raises(DB::ConnectionLost) { command.call(cnn, kept) }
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
