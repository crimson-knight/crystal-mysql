require "./spec_helper"

# Opens one connection, runs the block on it, then closes it and runs the
# block again, so each spec sees an open and a closed connection.
private def with_open_then_closed_connection(&block : DB::Connection ->)
  connection = DB.connect(db_url)
  begin
    block.call(connection)
  ensure
    connection.close
  end
  block.call(connection)
end

describe MySql::Connection do
  describe ".new" do
    context "golden behavior" do
      it "keeps the version the server sends in its handshake" do
        DB.connect(db_url, &.server_version.should_not(be_nil))
      end
    end

    context "at the boundary" do
      it "keeps the handshake version on a connection that names its database" do
        with_db "crystal_mysql_test" do |db|
          db.using_connection(&.server_version.should_not(be_nil))
        end
      end
    end

    context "just past the boundary" do
      it "raises for a login the server refuses, so no connection keeps a version" do
        expect_raises(MySql::Connection::PacketError, /Access denied/) do
          DB.connect("mysql://crystal_mysql_no_such_user@#{database_host}")
        end
      end
    end
  end

  describe "#driver_name" do
    context "golden behavior" do
      it "returns mysql, the name MySql::Driver registers" do
        DB.connect db_url do |cnn|
          cnn.driver_name.should eq("mysql")
          DB.driver_class(cnn.driver_name).should eq(MySql::Driver)
        end
      end
    end

    context "at the boundary" do
      it "returns mysql for a connection checked out of a pool" do
        DB.open db_url do |db|
          db.using_connection(&.driver_name).should eq("mysql")
        end
      end
    end

    context "just past the boundary" do
      it "returns mysql once the connection is closed" do
        with_open_then_closed_connection(&.driver_name.should(eq("mysql")))
      end

      it "is the only spelling the driver registers: MySQL in capitals finds no driver" do
        expect_raises(ArgumentError, /no driver was registered for the schema "MySQL"/) do
          DB.driver_class("MySQL")
        end
      end
    end
  end

  describe "#server_version" do
    context "golden behavior" do
      it "returns the version from the server's handshake" do
        DB.connect db_url do |cnn|
          # MariaDB before 11 prefixes the handshake version with "5.5.5-", which VERSION() leaves out.
          reported_version = cnn.server_version || fail "server_version is nil"
          reported_version.should end_with(cnn.scalar("SELECT VERSION()").as(String))
        end
      end
    end

    context "at the boundary" do
      it "returns the same version for a connection checked out of a pool" do
        DB.open db_url do |db|
          db.using_connection do |cnn|
            cnn.server_version.should_not be_nil
            cnn.server_version.should eq(DB.connect(db_url) { |direct| direct.server_version })
          end
        end
      end
    end

    context "just past the boundary" do
      it "returns the handshake version once the connection is closed, without the server" do
        versions = [] of String?
        with_open_then_closed_connection { |cnn| versions << cnn.server_version }
        versions.first.should_not be_nil
        versions.last.should eq(versions.first)
      end
    end
  end

  describe "#server_name" do
    context "golden behavior" do
      it "names MySQL or MariaDB from the version" do
        DB.connect db_url do |cnn|
          expected = cnn.scalar("SELECT VERSION()").as(String).includes?("MariaDB") ? "MariaDB" : "MySQL"
          cnn.server_name.should eq(expected)
        end
      end
    end

    context "at the boundary" do
      it "names MySQL or MariaDB for a connection checked out of a pool" do
        DB.open db_url do |db|
          db.using_connection(&.server_name).should eq(MySql::Connection.server_name_for(db.scalar("SELECT VERSION()").as(String)))
        end
      end
    end

    context "just past the boundary" do
      it "keeps the same name once the connection is closed" do
        names = [] of String?
        with_open_then_closed_connection { |cnn| names << cnn.server_name }
        names.first.should_not be_nil
        names.last.should eq(names.first)
      end
    end
  end

  describe ".server_name_for" do
    context "golden behavior" do
      it "names MySQL and MariaDB versions" do
        MySql::Connection.server_name_for("8.4.9").should eq("MySQL")
        MySql::Connection.server_name_for("12.2.2-MariaDB-ubu2404").should eq("MariaDB")
      end
    end

    context "at the boundary" do
      it "names MariaDB when the version is the word MariaDB alone, or carries MariaDB 10's 5.5.5- prefix" do
        MySql::Connection.server_name_for("MariaDB").should eq("MariaDB")
        MySql::Connection.server_name_for("5.5.5-10.11.6-MariaDB-ubu2204").should eq("MariaDB")
      end
    end

    context "just past the boundary" do
      it "names MySQL, never MariaDB, for an empty version and for MariaDB spelled in another case" do
        MySql::Connection.server_name_for("").should eq("MySQL")
        MySql::Connection.server_name_for("10.11.6-mariadb").should_not eq("MariaDB")
      end
    end
  end
end
