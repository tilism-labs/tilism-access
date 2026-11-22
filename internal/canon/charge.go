package canon

import (
	"reflect"
	"slices"
)

// The decoder charges each allocation at the size the runtime takes for it, its size class, when it allocates it, and
// refuses a document that would pass Limits.MaxHeld. So the bytes allocated over the whole decode, garbage included, are at
// most the bytes charged.

func (d *decoder) charge(n int) error {
	d.held += n
	if d.held > d.lim.MaxHeld {
		return Refuse(ErrLimit, "decoding would hold more than %d bytes, at byte %d", d.lim.MaxHeld, d.pos)
	}
	return nil
}

// sizeClasses are the Go runtime's allocation size classes up to 32 KiB. An allocation takes the smallest class that
// holds it.
var sizeClasses = [...]int{
	8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256, 288, 320, 352, 384, 416, 448, 480, 512,
	576, 640, 704, 768, 896, 1024, 1152, 1280, 1408, 1536, 1792, 2048, 2304, 2688, 3072, 3200, 3456, 4096, 4864, 5376,
	6144, 6528, 6784, 6912, 8192, 9472, 9728, 10240, 10880, 12288, 13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576,
	27264, 28672, 32768,
}

const (
	// pageSize is what the runtime rounds an allocation over 32 KiB up to a multiple of.
	pageSize = 8192
	// mallocHeader is what the runtime adds to an object with pointers over noHeaderLimit bytes. It is added to every
	// object over the limit here, with pointers or not, which is a bound.
	mallocHeader  = 8
	noHeaderLimit = 512
	// tinyBlock is what a string of 1 to 15 bytes can take of its own, from the runtime's tiny allocator.
	tinyBlock = 16
	// sliceHeader is the heap allocation of reflect.MakeSlice.
	sliceHeader = 32
)

func allocSize(n int) int {
	if n > sizeClasses[len(sizeClasses)-1] {
		return (n + pageSize - 1) / pageSize * pageSize
	}
	i, _ := slices.BinarySearch(sizeClasses[:], n)
	return sizeClasses[i]
}

func structBytes(size int) int {
	if size > noHeaderLimit {
		size += mallocHeader
	}
	return max(tinyBlock, allocSize(size))
}

func stringBytes(n int) int {
	switch {
	case n == 0:
		return 0
	case n < tinyBlock:
		return tinyBlock
	}
	return allocSize(n)
}

func arrayBytes(size uintptr, capacity int) int {
	n := int(size) * capacity
	if n > noHeaderLimit {
		n += mallocHeader
	}
	return allocSize(n)
}

func (d *decoder) newSlice(v reflect.Value, t reflect.Type) error {
	if err := d.charge(sliceHeader); err != nil {
		return err
	}
	v.Set(reflect.MakeSlice(t, 0, 0))
	return nil
}

// appendSlot makes room for 1 more element at the end of the slice v, whose elements are size bytes, by doubling the
// capacity from 4 when the slice is full, and charges the new array and its header.
func (d *decoder) appendSlot(v reflect.Value, size uintptr) error {
	i := v.Len()
	if i == v.Cap() {
		newCap := max(4, 2*i)
		if err := d.charge(arrayBytes(size, newCap) + sliceHeader); err != nil {
			return err
		}
		grown := reflect.MakeSlice(v.Type(), i, newCap)
		reflect.Copy(grown, v)
		v.Set(grown)
	}
	v.SetLen(i + 1)
	return nil
}
