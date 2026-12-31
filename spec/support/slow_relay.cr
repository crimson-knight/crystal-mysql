require "socket"

# A TCP relay that ends its client's connection late, as Docker's published port
# does. When the server has ended the connection, the client's side gets the end
# of the stream and still takes everything the client writes for a while. Only
# then are the client's packets refused.
class SlowRelay
  getter port : Int32
  @clients = [] of TCPSocket

  def initialize(@server_host : String, @server_port : Int32, @stays_open : Time::Span = 300.milliseconds)
    @listener = TCPServer.new("127.0.0.1", 0)
    @port = @listener.local_address.port
    spawn(name: "slow-relay-accept") do
      while client = @listener.accept?
        @clients << client
        relay(client)
      end
    end
  end

  def stop : Nil
    @listener.close
    @clients.each(&.close)
  end

  private def relay(client : TCPSocket) : Nil
    server = TCPSocket.new(@server_host, @server_port)
    [client, server].each(&.sync = true)
    spawn(name: "slow-relay-to-server") { copy(client, server) }
    spawn(name: "slow-relay-to-client") do
      copy(server, client)
      client.close_write rescue nil
      sleep @stays_open
      [client, server].each(&.close)
    end
  end

  # Copies until *source* ends. What *target* no longer takes is dropped.
  private def copy(source : TCPSocket, target : TCPSocket) : Nil
    bytes = Bytes.new(16_384)
    while (count = source.read(bytes)) > 0
      target.write(bytes[0, count]) rescue nil
    end
  rescue IO::Error
    # *source* was closed or reset, which is its end too
  end
end
