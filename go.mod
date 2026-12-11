// The repository's root holds no package: each directory beside this file is a
// module of its own (ping, dns, telnet, udp, web, iface, examples). This file
// makes the root a module too, so that the go command, looking for one of them
// by commit, never takes the root for a newer, incompatible go-ping: the root's
// old tags (v0.9.0 to v2.0.1) are go-ping's.
module github.com/dmartsapp/go-net

go 1.27.5
