package canon

import (
	"runtime/metrics"
	"slices"
	"testing"
)

// TestSizeClassesAreTheRuntimes reads the runtime's classes from the buckets of /gc/heap/allocs-by-size:bytes, which has
// 1 bucket per class up to 32 KiB, where MemStats.BySize stops at 18 KiB. A bucket starts 1 byte over the class below
// it, so a bucket's class is the start of the next, less 1.
func TestSizeClassesAreTheRuntimes(t *testing.T) {
	sample := []metrics.Sample{{Name: "/gc/heap/allocs-by-size:bytes"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindFloat64Histogram {
		t.Fatalf("the runtime has no allocs-by-size histogram, and reports %v", sample[0].Value.Kind())
	}
	bounds := sample[0].Value.Float64Histogram().Buckets
	runtimeClasses := make([]int, 0, len(bounds))
	for _, b := range bounds[1 : len(bounds)-1] {
		runtimeClasses = append(runtimeClasses, int(b)-1)
	}
	if !slices.Equal(runtimeClasses, sizeClasses[:]) {
		t.Errorf("sizeClasses is %v, and the runtime's is %v", sizeClasses, runtimeClasses)
	}
	if got := slices.Max(runtimeClasses); got != 32<<10 {
		t.Errorf("the runtime's largest class is %d, and the table claims every class up to 32 KiB", got)
	}
}

func TestAllocSizeRoundsToAClassAndThenToPages(t *testing.T) {
	for _, row := range []struct{ n, want int }{
		{1, 8}, {16, 16}, {17, 24}, {512, 512}, {513, 576}, {2056, 2304}, {32768, 32768}, {32769, 40960}, {40961, 49152},
	} {
		if got := allocSize(row.n); got != row.want {
			t.Errorf("allocSize(%d) = %d, want %d", row.n, got, row.want)
		}
	}
}
