package dpi

import (
	"bytes"
	"strconv"
	"testing"
	"unsafe"
)

func TestFECDecoderOwnsPendingShard(t *testing.T) {
	first := []byte("first packet, longer one")
	second := []byte("second")
	parity := PutXORParity(make([]byte, fecMaxSize+4), first, second)
	for _, parityFirst := range []bool{false, true} {
		t.Run("parity_first="+strconv.FormatBool(parityFirst), func(t *testing.T) {
			var decoder FECDecoder
			for group := uint32(1); group <= fecSlots+1; group++ {
				wire := make([]byte, fecMaxSize+4)
				var recovered []byte
				if parityFirst {
					if got := decoder.OnParity(group, wire[:copy(wire, parity)]); got != nil {
						t.Fatal("parity alone recovered a packet")
					}
					recovered = decoder.OnData(group, ShardData0, wire[:copy(wire, first)])
				} else {
					if got := decoder.OnData(group, ShardData0, wire[:copy(wire, first)]); got != nil {
						t.Fatal("data alone recovered a packet")
					}
					recovered = decoder.OnParity(group, wire[:copy(wire, parity)])
				}
				if !bytes.Equal(recovered, second) {
					t.Fatalf("group %d: recovered %q, want %q", group, recovered, second)
				}
				if got := decoder.OnData(group, ShardData0, first); got != nil {
					t.Fatal("duplicate data recovered a packet")
				}
				if got := decoder.OnParity(group, parity); got != nil {
					t.Fatal("duplicate parity recovered a packet")
				}
			}
		})
	}
}

func TestFECDecoderSizeLimits(t *testing.T) {
	first := bytes.Repeat([]byte{0xaf}, fecMaxSize)
	second := bytes.Repeat([]byte{0x53}, fecMaxSize-1)
	parity := PutXORParity(make([]byte, fecMaxSize+4), first, second)
	var decoder FECDecoder

	decoder.OnParity(1, make([]byte, fecMaxSize+5))
	if got := decoder.OnData(1, ShardData1, second); got != nil {
		t.Fatal("oversized parity was stored")
	}
	if got := decoder.OnParity(1, parity); !bytes.Equal(got, first) {
		t.Fatalf("valid parity recovered %d bytes, want %d", len(got), len(first))
	}

	decoder.OnData(2, ShardData0, make([]byte, fecMaxSize+1))
	if got := decoder.OnParity(2, parity); got != nil {
		t.Fatal("oversized data was stored")
	}
	if got := decoder.OnData(2, ShardData1, second); !bytes.Equal(got, first) {
		t.Fatalf("valid data recovered %d bytes, want %d", len(got), len(first))
	}
}

var benchmarkDecoder *FECDecoder

func BenchmarkFECDecoderCold(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		benchmarkDecoder = new(FECDecoder)
	}
	b.ReportMetric(float64(unsafe.Sizeof(FECDecoder{})), "decoder-B")
}

func BenchmarkFECDecoder(b *testing.B) {
	for _, size := range []int{128, 1200} {
		first := bytes.Repeat([]byte{0xaf}, size)
		second := bytes.Repeat([]byte{0x53}, size-size/4)
		parity := PutXORParity(make([]byte, fecMaxSize+4), first, second)

		b.Run(strconv.Itoa(size)+"/no_loss", func(b *testing.B) {
			var decoder FECDecoder
			group := uint32(1)
			b.ReportAllocs()
			for b.Loop() {
				decoder.OnData(group, ShardData0, first)
				decoder.OnData(group, ShardData1, second)
				decoder.OnParity(group, parity)
				group++
			}
		})
		b.Run(strconv.Itoa(size)+"/single_loss", func(b *testing.B) {
			var decoder FECDecoder
			group := uint32(1)
			b.ReportAllocs()
			for b.Loop() {
				decoder.OnData(group, ShardData0, first)
				decoder.OnParity(group, parity)
				group++
			}
		})
		b.Run(strconv.Itoa(size)+"/parity_first", func(b *testing.B) {
			var decoder FECDecoder
			group := uint32(1)
			b.ReportAllocs()
			for b.Loop() {
				decoder.OnParity(group, parity)
				decoder.OnData(group, ShardData1, second)
				group++
			}
		})
		b.Run(strconv.Itoa(size)+"/reordered_groups", func(b *testing.B) {
			var decoder FECDecoder
			group := uint32(1)
			b.ReportAllocs()
			for b.Loop() {
				decoder.OnData(group, ShardData0, first)
				decoder.OnParity(group+1, parity)
				decoder.OnData(group+1, ShardData1, second)
				decoder.OnParity(group, parity)
				group += 2
			}
		})
	}
}
