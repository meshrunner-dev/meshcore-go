module meshrunner.dev/pkg/meshcore

go 1.26.0

require (
	filippo.io/edwards25519 v1.2.0
	golang.org/x/crypto v0.60.0
)

require (
	github.com/alecthomas/kong v1.16.1
	github.com/eclipse/paho.mqtt.golang v1.5.1
)

require (
	github.com/gorilla/websocket v1.5.3 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sync v0.17.0 // indirect
)

retract v1.2.0 // repo tag and published module bytes diverged; use v1.3.0 or later
