package v2raygrpc

import (
	"google.golang.org/grpc/experimental"
	"google.golang.org/grpc/mem"
)

// grpc-go takes the buffer of a message from pools of 256 bytes, 4, 16 and 32 KB, and then 1 MB. A
// relayed read of 32 KB is a few bytes more with its header, so each took a whole megabyte: ten
// uploads held 90 MB, and clearing and collecting those buffers took more than half of the CPU
// time. The sizes between are added here.
//
// The pool is one for the process, and may only be set before gRPC is used: hence in init.
func init() {
	experimental.SetDefaultBufferPool(hBufferPool())
}

func hBufferPool() mem.BufferPool {
	pool, err := mem.NewBinaryTieredBufferPool(8, 12, 14, 15, 16, 17, 18, 20) // powers of two
	if err != nil {
		panic(err) // only for a size that is no power of two in range: the test calls this
	}
	return pool
}
