APP     = netprobe
VERSION = 0.1.2
PREFIX ?= /usr/local

GO      ?= go
LDFLAGS  = -s -w -X main.Version=$(VERSION)
