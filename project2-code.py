import sys
import socket
import threading
import time
import struct

INF = 999999

# Global state variables
my_id = None
my_ip = None
my_port = None
update_interval = 0
packet_count = 0
running = False
started = False

# DATA STRUCTURE: Server Info & Neighbors
# servers: {server_id: {'ip': str, 'port': int}}
servers = {}
# neighbors: {neighbor_id: direct_link_cost}
neighbors = {}
# disabled_neighbors: set of neighbor_ids closed via `disable`
disabled_neighbors = set()
# neighbor_dvs: {neighbor_id: {dest_id: advertised_cost}}
neighbor_dvs = {}
# last_heard: {neighbor_id: timestamp_of_last_packet}
last_heard = {}

# DATA STRUCTURE: Routing Table
# routing_table: {dest_id: {'next_hop': int, 'cost': int}}
routing_table = {}

sock = None
lock = threading.RLock()


def parse_topology(filename):
    global my_id, my_ip, my_port
    with open(filename, 'r') as f:
        lines = [line.strip() for line in f if line.strip()]

    num_servers = int(lines[0])
    num_neighbors = int(lines[1])

    servers.clear()
    neighbors.clear()
    disabled_neighbors.clear()
    neighbor_dvs.clear()
    last_heard.clear()
    routing_table.clear()
    my_id = None

    # Read all server entries
    for i in range(2, 2 + num_servers):
        parts = lines[i].split()
        s_id = int(parts[0])
        s_ip = parts[1]
        s_port = int(parts[2])
        servers[s_id] = {'ip': s_ip, 'port': s_port}
        routing_table[s_id] = {'next_hop': -1, 'cost': INF}

    # Read neighbor edges
    for i in range(2 + num_servers, 2 + num_servers + num_neighbors):
        parts = lines[i].split()
        id1 = int(parts[0])
        id2 = int(parts[1])
        cost = INF if parts[2].lower() == 'inf' else int(parts[2])

        # Determine which ID is the local host
        if my_id is None:
            my_id = id1
            my_ip = servers[my_id]['ip']
            my_port = servers[my_id]['port']
            routing_table[my_id] = {'next_hop': my_id, 'cost': 0}

        neighbor_id = id2 if id1 == my_id else id1
        neighbors[neighbor_id] = cost
        last_heard[neighbor_id] = time.time()

    recompute_routing_table()


def recompute_routing_table():
    for dest_id in servers:
        if dest_id == my_id:
            routing_table[dest_id] = {'next_hop': my_id, 'cost': 0}
            continue

        best_cost = INF
        best_next_hop = -1

        # Direct link to neighbor
        if dest_id in neighbors and dest_id not in disabled_neighbors:
            if neighbors[dest_id] < best_cost:
                best_cost = neighbors[dest_id]
                best_next_hop = dest_id

        # Bellman-Ford: min_v (c(my_id, v) + D_v(dest_id))
        for n_id, link_cost in neighbors.items():
            if n_id in disabled_neighbors or link_cost >= INF:
                continue
            dv = neighbor_dvs.get(n_id)
            if not dv:
                continue
            n_cost = dv.get(dest_id, INF)
            if n_cost >= INF:
                continue
            candidate_cost = link_cost + n_cost
            if candidate_cost < best_cost:
                best_cost = candidate_cost
                best_next_hop = n_id

        routing_table[dest_id] = {'next_hop': best_next_hop, 'cost': best_cost}


# DATA STRUCTURE: Update Message Format (Binary Packing)
# Header: num_fields (H), sender_port (H), sender_ip (4s)
# Entry (12 bytes each): dest_ip (4s), dest_port (H), padding (H), dest_id (H), cost (H)
def create_update_packet():
    with lock:
        num_fields = len(routing_table)
        ip_bytes = socket.inet_aton(my_ip)
        packet = struct.pack('!HH4s', num_fields, my_port, ip_bytes)

        for dest_id, info in routing_table.items():
            d_ip = socket.inet_aton(servers[dest_id]['ip'])
            d_port = servers[dest_id]['port']
            cost = 65535 if info['cost'] >= INF else info['cost']
            packet += struct.pack('!4sHHHH', d_ip, d_port, 0x0, dest_id, cost)
        return packet


def send_updates():
    if not running or sock is None:
        return
    packet = create_update_packet()
    with lock:
        targets = [
            (servers[n_id]['ip'], servers[n_id]['port'])
            for n_id, cost in neighbors.items()
            if n_id not in disabled_neighbors and cost < INF and n_id in servers
        ]
    for n_ip, n_port in targets:
        try:
            sock.sendto(packet, (n_ip, n_port))
        except OSError:
            pass


def receive_loop():
    global packet_count
    while running:
        try:
            data, addr = sock.recvfrom(4096)
            if not running:
                break

            if len(data) < 8:
                continue

            num_fields, sender_port, sender_ip_bytes = struct.unpack('!HH4s', data[:8])
            sender_ip = socket.inet_ntoa(sender_ip_bytes)

            if len(data) < 8 + num_fields * 12:
                continue

            with lock:
                # Find sender ID from IP/Port
                sender_id = None
                for s_id, info in servers.items():
                    if info['ip'] == sender_ip and info['port'] == sender_port:
                        sender_id = s_id
                        break

                if sender_id is None or sender_id == my_id:
                    continue

                if sender_id in disabled_neighbors:
                    continue

                sender_dv = {}
                offset = 8
                for _ in range(num_fields):
                    d_ip_bytes, d_port, pad, d_id, cost = struct.unpack(
                        '!4sHHHH', data[offset:offset + 12]
                    )
                    d_ip = socket.inet_ntoa(d_ip_bytes)
                    if d_id not in servers:
                        servers[d_id] = {'ip': d_ip, 'port': d_port}
                    sender_dv[d_id] = INF if cost == 65535 else cost
                    offset += 12

                # Handle newly added neighbor if it advertises a link to us
                if sender_id not in neighbors:
                    inferred = sender_dv.get(my_id, INF)
                    if inferred < INF:
                        neighbors[sender_id] = inferred
                    else:
                        continue

                if neighbors[sender_id] >= INF:
                    continue

                packet_count += 1
                last_heard[sender_id] = time.time()
                neighbor_dvs[sender_id] = sender_dv
                recompute_routing_table()

            print(f"RECEIVED A MESSAGE FROM SERVER {sender_id}", flush=True)

        except socket.timeout:
            continue
        except OSError:
            break
        except Exception:
            if running:
                continue


def periodic_timer():
    while running:
        end_time = time.time() + update_interval
        while time.time() < end_time:
            if not running:
                return
            time.sleep(min(0.2, max(0.0, end_time - time.time())))

        if not running:
            break

        # Check for timed-out neighbors (3 missed intervals)
        now = time.time()
        with lock:
            changed = False
            for n_id in list(neighbors.keys()):
                if n_id in disabled_neighbors or neighbors[n_id] >= INF:
                    continue
                if (now - last_heard.get(n_id, now)) >= (3 * update_interval):
                    neighbors[n_id] = INF
                    neighbor_dvs.pop(n_id, None)
                    changed = True
            if changed:
                recompute_routing_table()

        send_updates()


def start_server(topo_file, interval):
    global update_interval, running, started, sock
    with lock:
        if started:
            return False, "Server already started"
        if interval <= 0:
            return False, "Routing update interval must be positive"
        try:
            parse_topology(topo_file)
        except Exception as e:
            return False, f"Failed to parse topology file: {e}"

        update_interval = interval
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", my_port))
            sock.settimeout(1.0)
        except OSError as e:
            if sock:
                sock.close()
                sock = None
            return False, f"Failed to bind port {my_port}: {e}"

        running = True
        started = True

        t_recv = threading.Thread(target=receive_loop, daemon=True)
        t_timer = threading.Thread(target=periodic_timer, daemon=True)
        t_recv.start()
        t_timer.start()
        return True, None


def parse_server_args(args):
    topo_file = None
    interval = None
    i = 0
    while i < len(args):
        if args[i] == '-t' and i + 1 < len(args):
            topo_file = args[i + 1]
            i += 2
        elif args[i] == '-i' and i + 1 < len(args):
            try:
                interval = float(args[i + 1])
            except ValueError:
                return None, None, "Invalid routing update interval"
            i += 2
        else:
            return None, None, f"Unexpected argument: {args[i]}"

    if not topo_file or interval is None:
        return None, None, "Usage: server -t <topology-file-name> -i <routing-update-interval>"
    return topo_file, interval, None


def handle_commands():
    global packet_count, running
    while True:
        try:
            cmd_line = input().strip()
            if not cmd_line:
                continue

            parts = cmd_line.split()
            cmd = parts[0].lower()

            if cmd == "server":
                topo_file, interval, err = parse_server_args(parts[1:])
                if err:
                    print(f"server {err}")
                    continue
                ok, err = start_server(topo_file, interval)
                if ok:
                    print("server SUCCESS")
                else:
                    print(f"server {err}")

            elif cmd == "update":
                if not started:
                    print("update Server not started")
                    continue
                if len(parts) != 4:
                    print("update Invalid arguments")
                    continue
                try:
                    id1, id2 = int(parts[1]), int(parts[2])
                    new_cost = INF if parts[3].lower() == "inf" else int(parts[3])
                except ValueError:
                    print("update Invalid arguments")
                    continue

                if id1 == my_id:
                    neighbor_id = id2
                elif id2 == my_id:
                    neighbor_id = id1
                else:
                    print("update Command must include this server's ID")
                    continue

                with lock:
                    if neighbor_id in neighbors:
                        neighbors[neighbor_id] = new_cost
                        if new_cost >= INF:
                            neighbor_dvs.pop(neighbor_id, None)
                        else:
                            disabled_neighbors.discard(neighbor_id)
                            last_heard[neighbor_id] = time.time()
                        recompute_routing_table()
                        print("update SUCCESS")
                    else:
                        print("update Server is not a neighbor")

            elif cmd == "step":
                if not started:
                    print("step Server not started")
                    continue
                send_updates()
                print("step SUCCESS")

            elif cmd == "packets":
                if not started:
                    print("packets Server not started")
                    continue
                with lock:
                    count = packet_count
                    packet_count = 0
                print("packets SUCCESS")
                print(count)

            elif cmd == "display":
                if not started:
                    print("display Server not started")
                    continue
                with lock:
                    print("display SUCCESS")
                    for dest_id in sorted(routing_table.keys()):
                        nh = routing_table[dest_id]['next_hop']
                        cost = routing_table[dest_id]['cost']
                        nh_str = "inf" if nh == -1 else str(nh)
                        cost_str = "inf" if cost >= INF else str(cost)
                        print(f"{dest_id} {nh_str} {cost_str}")

            elif cmd == "disable":
                if not started:
                    print("disable Server not started")
                    continue
                if len(parts) != 2:
                    print("disable Invalid arguments")
                    continue
                try:
                    target_id = int(parts[1])
                except ValueError:
                    print("disable Invalid server ID")
                    continue
                with lock:
                    if target_id in neighbors:
                        neighbors[target_id] = INF
                        disabled_neighbors.add(target_id)
                        neighbor_dvs.pop(target_id, None)
                        recompute_routing_table()
                        print("disable SUCCESS")
                    else:
                        print("disable Target is not a neighbor")

            elif cmd == "crash":
                if not started:
                    print("crash Server not started")
                    continue
                with lock:
                    running = False
                    for n_id in list(neighbors.keys()):
                        neighbors[n_id] = INF
                    neighbor_dvs.clear()
                    recompute_routing_table()
                    if sock:
                        sock.close()
                print("crash SUCCESS")
                break

            else:
                print(f"{parts[0]} Unknown command")

        except EOFError:
            break
        except KeyboardInterrupt:
            if started:
                running = False
                if sock:
                    sock.close()
            break
        except Exception as e:
            print(f"Error: {e}")


def main():
    if len(sys.argv) > 1:
        args = sys.argv[1:]
        if args[0].lower() == 'server':
            args = args[1:]
        topo_file, interval, err = parse_server_args(args)
        if err:
            print(f"server {err}")
            sys.exit(1)
        ok, err = start_server(topo_file, interval)
        if ok:
            print("server SUCCESS")
        else:
            print(f"server {err}")
            sys.exit(1)

    handle_commands()


if __name__ == "__main__":
    main()
