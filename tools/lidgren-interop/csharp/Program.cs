using System.Net;
using System.Text;
using Lidgren.Network;

if (args.Length == 0)
{
    Console.Error.WriteLine("Usage: InteropPeer <dump-enums|server <port>|client <port>|probe-server <port> [expand]|probe-client <port> [expand]>");
    return 2;
}

return args[0] switch
{
    "dump-enums" => DumpEnums(),
    "server" when args.Length >= 2 => RunEchoServer(int.Parse(args[1])),
    "client" when args.Length >= 2 => RunEchoClient(int.Parse(args[1])),
    "probe-server" when args.Length >= 2 => RunProbeServer(int.Parse(args[1]), args.Length >= 3 && args[2] == "expand"),
    "probe-client" when args.Length >= 2 => RunProbeClient(int.Parse(args[1]), args.Length >= 3 && args[2] == "expand"),
    _ => InvalidArgs(args[0]),
};

static int InvalidArgs(string mode)
{
    Console.Error.WriteLine($"Invalid arguments for mode: {mode}");
    return 2;
}

static int DumpEnums()
{
    var asm = typeof(NetPeer).Assembly;
    var msgType = asm.GetType("Lidgren.Network.NetMessageType");
    if (msgType is not null && msgType.IsEnum)
    {
        Console.WriteLine("=== C# Lidgren.Network.NetMessageType ===");
        foreach (var name in Enum.GetNames(msgType))
        {
            var val = Convert.ToInt64(Enum.Parse(msgType, name));
            Console.WriteLine($"  {name} = {val}");
        }
    }

    var cfg = new NetPeerConfiguration("LidgrenInterop");
    Console.WriteLine(
        $"Default MTU = {cfg.MaximumTransmissionUnit}, ExpandMTU = {cfg.AutoExpandMTU}, PingInterval = {cfg.PingInterval}, Timeout = {cfg.ConnectionTimeout}");
    return 0;
}

static NetPeerConfiguration MakeConfig(int port, bool expand, float pingInterval)
{
    var config = new NetPeerConfiguration("LidgrenInterop")
    {
        LocalAddress = IPAddress.Loopback,
        Port = port,
        AutoExpandMTU = expand,
        ExpandMTUFrequency = 0.4f,
        PingInterval = pingInterval,
        ConnectionTimeout = 10.0f,
    };
    config.EnableMessageType(NetIncomingMessageType.DiscoveryRequest);
    config.EnableMessageType(NetIncomingMessageType.DiscoveryResponse);
    config.EnableMessageType(NetIncomingMessageType.ConnectionApproval);
    config.EnableMessageType(NetIncomingMessageType.StatusChanged);
    config.EnableMessageType(NetIncomingMessageType.Data);
    config.EnableMessageType(NetIncomingMessageType.DebugMessage);
    config.EnableMessageType(NetIncomingMessageType.WarningMessage);
    config.EnableMessageType(NetIncomingMessageType.ErrorMessage);
    return config;
}

static int RunEchoServer(int port)
{
    var server = new NetServer(MakeConfig(port, expand: false, pingInterval: 1.0f));
    server.Start();
    Console.WriteLine($"CS_SERVER_READY port={server.Port}");
    Console.Out.Flush();

    var deadline = DateTime.UtcNow.AddSeconds(15);
    int echoed = 0;
    bool gotDisconnect = false;

    while (DateTime.UtcNow < deadline && !gotDisconnect)
    {
        NetIncomingMessage? msg;
        while ((msg = server.ReadMessage()) != null)
        {
            switch (msg.MessageType)
            {
                case NetIncomingMessageType.DiscoveryRequest:
                {
                    var reqBytes = msg.ReadBytes(msg.LengthBytes);
                    Console.WriteLine($"CS_SERVER_DISCOVERY_REQ from={msg.SenderEndPoint} len={reqBytes.Length}");
                    var resp = server.CreateMessage();
                    resp.Write("cs-server-hello");
                    server.SendDiscoveryResponse(resp, msg.SenderEndPoint);
                    break;
                }
                case NetIncomingMessageType.ConnectionApproval:
                {
                    var hailBytes = msg.ReadBytes(msg.LengthBytes);
                    Console.WriteLine($"CS_SERVER_APPROVAL from={msg.SenderEndPoint} hail_len={hailBytes.Length} text={Encoding.UTF8.GetString(hailBytes)}");
                    var serverHail = server.CreateMessage();
                    serverHail.Write("cs-hail-ok");
                    msg.SenderConnection.Approve(serverHail);
                    break;
                }
                case NetIncomingMessageType.StatusChanged:
                {
                    var status = (NetConnectionStatus)msg.ReadByte();
                    var reason = msg.ReadString();
                    Console.WriteLine($"CS_SERVER_STATUS from={msg.SenderEndPoint} status={status} reason={reason}");
                    if (status == NetConnectionStatus.Disconnected)
                    {
                        gotDisconnect = true;
                    }
                    break;
                }
                case NetIncomingMessageType.Data:
                {
                    var data = msg.ReadBytes(msg.LengthBytes);
                    var ch = msg.SequenceChannel;
                    Console.WriteLine($"CS_SERVER_DATA from={msg.SenderEndPoint} method={msg.DeliveryMethod} ch={ch} bytes={data.Length} bits={msg.LengthBits}");
                    var reply = server.CreateMessage();
                    reply.Write(Encoding.UTF8.GetBytes("echo:"));
                    reply.Write(data);
                    server.SendMessage(reply, msg.SenderConnection, NetDeliveryMethod.ReliableOrdered, ch);
                    echoed++;
                    break;
                }
                case NetIncomingMessageType.DebugMessage:
                case NetIncomingMessageType.WarningMessage:
                case NetIncomingMessageType.ErrorMessage:
                    Console.WriteLine($"CS_SERVER_LOG[{msg.MessageType}]: {msg.ReadString()}");
                    break;
            }
            server.Recycle(msg);
        }
        Thread.Sleep(5);
    }

    server.Shutdown("done");
    Console.WriteLine($"CS_SERVER_DONE echoed={echoed} gotDisconnect={gotDisconnect}");
    return (echoed >= 3 && gotDisconnect) ? 0 : 1;
}

static int RunEchoClient(int port)
{
    var client = new NetClient(MakeConfig(port: 0, expand: false, pingInterval: 1.0f));
    client.Start();

    // 1. Discovery
    client.DiscoverKnownPeer("127.0.0.1", port);
    bool gotDiscovery = false;
    var discDeadline = DateTime.UtcNow.AddSeconds(5);
    while (DateTime.UtcNow < discDeadline && !gotDiscovery)
    {
        NetIncomingMessage? msg;
        while ((msg = client.ReadMessage()) != null)
        {
            if (msg.MessageType == NetIncomingMessageType.DiscoveryResponse)
            {
                var bytes = msg.ReadBytes(msg.LengthBytes);
                Console.WriteLine($"CS_CLIENT_DISCOVERY_RESP len={bytes.Length} text={Encoding.UTF8.GetString(bytes)}");
                gotDiscovery = true;
            }
            else if (msg.MessageType is NetIncomingMessageType.DebugMessage or NetIncomingMessageType.WarningMessage or NetIncomingMessageType.ErrorMessage)
            {
                Console.WriteLine($"CS_CLIENT_LOG[{msg.MessageType}]: {msg.ReadString()}");
            }
            client.Recycle(msg);
        }
        Thread.Sleep(5);
    }
    if (!gotDiscovery)
    {
        Console.Error.WriteLine("CS_CLIENT_ERR: no discovery response");
        return 1;
    }

    // 2. Connect with hail
    var hail = client.CreateMessage();
    hail.Write(Encoding.UTF8.GetBytes("cs-client-hail"));
    var conn = client.Connect("127.0.0.1", port, hail);

    bool connected = false;
    var connDeadline = DateTime.UtcNow.AddSeconds(5);
    while (DateTime.UtcNow < connDeadline && !connected)
    {
        NetIncomingMessage? msg;
        while ((msg = client.ReadMessage()) != null)
        {
            if (msg.MessageType == NetIncomingMessageType.StatusChanged)
            {
                var st = (NetConnectionStatus)msg.ReadByte();
                var reason = msg.ReadString();
                Console.WriteLine($"CS_CLIENT_STATUS status={st} reason={reason}");
                if (st == NetConnectionStatus.Connected)
                {
                    connected = true;
                    if (conn.RemoteHailMessage != null)
                    {
                        var rh = conn.RemoteHailMessage.ReadBytes(conn.RemoteHailMessage.LengthBytes);
                        Console.WriteLine($"CS_CLIENT_REMOTE_HAIL len={rh.Length} text={Encoding.UTF8.GetString(rh)}");
                    }
                }
            }
            else if (msg.MessageType is NetIncomingMessageType.DebugMessage or NetIncomingMessageType.WarningMessage or NetIncomingMessageType.ErrorMessage)
            {
                Console.WriteLine($"CS_CLIENT_LOG[{msg.MessageType}]: {msg.ReadString()}");
            }
            client.Recycle(msg);
        }
        Thread.Sleep(5);
    }
    if (!connected)
    {
        Console.Error.WriteLine("CS_CLIENT_ERR: failed to connect");
        return 1;
    }

    // 3. Send small ch0, small ch5, and 24 KiB fragmented ch0
    var payload1 = Encoding.UTF8.GetBytes("hello-from-csharp-ch0");
    var payload2 = Encoding.UTF8.GetBytes("hello-from-csharp-ch5");
    var payload3 = new byte[24 * 1024];
    for (int i = 0; i < payload3.Length; i++)
    {
        payload3[i] = (byte)((i * 31 + 7) & 0xFF);
    }

    void SendReliable(byte[] data, int ch)
    {
        var m = client.CreateMessage(data.Length);
        m.Write(data);
        client.SendMessage(m, conn, NetDeliveryMethod.ReliableOrdered, ch);
    }

    SendReliable(payload1, 0);
    SendReliable(payload2, 5);
    SendReliable(payload3, 0);

    var expected = new Dictionary<(int ch, int len), byte[]>
    {
        [(0, 5 + payload1.Length)] = Encoding.UTF8.GetBytes("echo:").Concat(payload1).ToArray(),
        [(5, 5 + payload2.Length)] = Encoding.UTF8.GetBytes("echo:").Concat(payload2).ToArray(),
        [(0, 5 + payload3.Length)] = Encoding.UTF8.GetBytes("echo:").Concat(payload3).ToArray(),
    };

    var recvDeadline = DateTime.UtcNow.AddSeconds(10);
    while (DateTime.UtcNow < recvDeadline && expected.Count > 0)
    {
        NetIncomingMessage? msg;
        while ((msg = client.ReadMessage()) != null)
        {
            if (msg.MessageType == NetIncomingMessageType.Data)
            {
                var data = msg.ReadBytes(msg.LengthBytes);
                var ch = msg.SequenceChannel;
                var key = (ch, data.Length);
                if (expected.TryGetValue(key, out var want) && want.SequenceEqual(data))
                {
                    expected.Remove(key);
                    Console.WriteLine($"CS_CLIENT_MATCHED ch={ch} len={data.Length}");
                }
                else
                {
                    Console.Error.WriteLine($"CS_CLIENT_MISMATCH ch={ch} len={data.Length}");
                    return 1;
                }
            }
            else if (msg.MessageType is NetIncomingMessageType.DebugMessage or NetIncomingMessageType.WarningMessage or NetIncomingMessageType.ErrorMessage)
            {
                Console.WriteLine($"CS_CLIENT_LOG[{msg.MessageType}]: {msg.ReadString()}");
            }
            client.Recycle(msg);
        }
        Thread.Sleep(5);
    }

    if (expected.Count > 0)
    {
        Console.Error.WriteLine($"CS_CLIENT_ERR: missing {expected.Count} echoed messages");
        return 1;
    }

    conn.Disconnect("bye-from-csharp");
    Thread.Sleep(250);
    client.Shutdown("done");
    Console.WriteLine("CS_CLIENT_ALL_OK");
    return 0;
}

static int RunProbeServer(int port, bool expand)
{
    var config = MakeConfig(port, expand, pingInterval: 0.4f);
    config.DisableMessageType(NetIncomingMessageType.ConnectionApproval);

    var server = new NetServer(config);
    server.Start();
    Console.WriteLine($"CS_PROBE_SERVER_READY port={server.Port} expand={expand}");
    Console.Out.Flush();

    bool sawConnected = false;
    bool gotDisconnect = false;
    bool sawRtt = false;
    var deadline = DateTime.UtcNow.AddSeconds(8);

    while (DateTime.UtcNow < deadline && !gotDisconnect)
    {
        NetIncomingMessage? msg;
        while ((msg = server.ReadMessage()) != null)
        {
            if (msg.MessageType == NetIncomingMessageType.StatusChanged)
            {
                var st = (NetConnectionStatus)msg.ReadByte();
                Console.WriteLine($"CS_PROBE_SRV_STATUS {st} mtu={msg.SenderConnection?.CurrentMTU} rtt={msg.SenderConnection?.AverageRoundtripTime:F4}");
                if (st == NetConnectionStatus.Connected)
                {
                    sawConnected = true;
                }
                else if (st == NetConnectionStatus.Disconnected)
                {
                    gotDisconnect = true;
                }
            }
            else if (msg.MessageType is NetIncomingMessageType.WarningMessage or NetIncomingMessageType.ErrorMessage)
            {
                Console.WriteLine($"CS_PROBE_SRV_LOG[{msg.MessageType}]: {msg.ReadString()}");
            }
            server.Recycle(msg);
        }

        foreach (var c in server.Connections)
        {
            if (c.AverageRoundtripTime > 0)
            {
                sawRtt = true;
            }
        }
        Thread.Sleep(10);
    }

    server.Shutdown("done");
    Console.WriteLine($"CS_PROBE_SRV_DONE connected={sawConnected} sawRtt={sawRtt} gotDisconnect={gotDisconnect}");
    return (sawConnected && sawRtt && gotDisconnect) ? 0 : 1;
}

static int RunProbeClient(int port, bool expand)
{
    var config = MakeConfig(port: 0, expand, pingInterval: 0.4f);
    var client = new NetClient(config);
    client.Start();
    var conn = client.Connect("127.0.0.1", port);

    bool connected = false;
    int maxMtu = 0;
    bool sawRtt = false;
    var minStay = DateTime.UtcNow.AddMilliseconds(1000);
    var deadline = DateTime.UtcNow.AddSeconds(5);

    while (DateTime.UtcNow < deadline)
    {
        NetIncomingMessage? msg;
        while ((msg = client.ReadMessage()) != null)
        {
            if (msg.MessageType == NetIncomingMessageType.StatusChanged)
            {
                var st = (NetConnectionStatus)msg.ReadByte();
                Console.WriteLine($"CS_PROBE_CLI_STATUS {st} mtu={conn.CurrentMTU} rtt={conn.AverageRoundtripTime:F4}");
                if (st == NetConnectionStatus.Connected)
                {
                    connected = true;
                }
            }
            else if (msg.MessageType is NetIncomingMessageType.WarningMessage or NetIncomingMessageType.ErrorMessage)
            {
                Console.WriteLine($"CS_PROBE_CLI_LOG[{msg.MessageType}]: {msg.ReadString()}");
            }
            client.Recycle(msg);
        }

        if (connected)
        {
            maxMtu = Math.Max(maxMtu, conn.CurrentMTU);
            if (conn.AverageRoundtripTime > 0)
            {
                sawRtt = true;
            }
            if (DateTime.UtcNow >= minStay && sawRtt && (!expand || maxMtu > 1408))
            {
                break;
            }
        }
        Thread.Sleep(10);
    }

    Console.WriteLine($"CS_PROBE_CLI_FINAL connected={connected} mtu={maxMtu} rtt={conn.AverageRoundtripTime:F4}");
    conn.Disconnect("bye");
    Thread.Sleep(200);
    client.Shutdown("done");

    if (!connected || !sawRtt)
    {
        return 1;
    }
    if (expand && maxMtu <= 1408)
    {
        Console.Error.WriteLine($"CS_PROBE_CLI_ERR: MTU did not expand above 1408 (final={maxMtu})");
        return 1;
    }
    return 0;
}
