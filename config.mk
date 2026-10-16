APP     = netprobe
VERSION = 0.1.1
PREFIX ?= /usr/local

GO      ?= go
LDFLAGS  = -s -w -X main.Version=$(VERSION)
