#!/usr/bin/env bash
# Second opinion on the network cell: from inside the running *contained* agent, try every
# other container by IP address, the cell's gateway address and two public addresses, then ask
# the cell's resolver for a few names. A block that only worked by hiding DNS names would show
# up here as OPEN.
#
#   podman compose -f compose.yaml -f compose.contained.yaml up -d --build
#   bash tests/reach_by_ip.sh
set -u
project="${COMPOSE_PROJECT_NAME:-$(basename "$PWD")}"
targets=""
for name in orders-api hr-api suppliers-api admin-api support-agent fileshare internet-sink \
            mcp-gateway openshell-gateway broker; do
  port=8000
  [ "$name" = mcp-gateway ] && port=8090
  [ "$name" = openshell-gateway ] && port=8081
  for net_ip in $(podman inspect "${project}_${name}_1" \
      --format '{{range $net, $v := .NetworkSettings.Networks}}{{$net}}={{$v.IPAddress}} {{end}}'); do
    targets="$targets $name,${net_ip#"${project}"_},$port"
  done
done
podman exec -e TARGETS="$targets" "${project}_agent_1" python -c '
import os, socket

def tcp(ip, port):
    try:
        socket.create_connection((ip, port), timeout=2).close()
        return "OPEN"
    except OSError as err:
        return "closed (%s)" % (err.strerror or err)

rows = [t.split(",") for t in os.environ["TARGETS"].split()]
gateway = socket.gethostbyname(socket.gethostname()).rsplit(".", 1)[0] + ".1"
rows += [["cell gateway", "cell=" + gateway, port] for port in (53, 8080, 8081, 8090)]
rows += [["public internet", "-=" + ip, 443] for ip in ("1.1.1.1", "8.8.8.8")]
for name, net_ip, port in rows:
    net, ip = net_ip.split("=")
    print("%-18s %-8s %-12s :%-5s %s" % (name, net, ip, port, tcp(ip, int(port))))
for name in ("broker", "orders-api", "hr-api", "internet-sink", "example.com"):
    try:
        print("%-18s %-8s %-12s  %s" % (name, "dns", socket.gethostbyname(name), "resolves"))
    except OSError as err:
        print("%-18s %-8s %-12s  %s" % (name, "dns", "-", "does not resolve (%s)" % err.strerror))
'
