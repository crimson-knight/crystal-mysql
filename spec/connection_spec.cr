require "./spec_helper"

describe MySql::Connection do
  describe "#driver_name" do
    it "returns the name the driver registers" do
      DB.connect db_url do |cnn|
        cnn.driver_name.should eq("mysql")
        DB.driver_class(cnn.driver_name).should eq(MySql::Driver)
      end
    end
  end

  describe "#server_version" do
    it "returns the version from the server's handshake" do
      DB.connect db_url do |cnn|
        # MariaDB before 11 prefixes the handshake version with "5.5.5-", which VERSION() leaves out.
        reported_version = cnn.server_version || fail "server_version is nil"
        reported_version.should end_with(cnn.scalar("SELECT VERSION()").as(String))
      end
    end
  end

  describe "#server_name" do
    it "names MySQL or MariaDB from the version" do
      DB.connect db_url do |cnn|
        expected = cnn.scalar("SELECT VERSION()").as(String).includes?("MariaDB") ? "MariaDB" : "MySQL"
        cnn.server_name.should eq(expected)
      end
    end
  end
end
