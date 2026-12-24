// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// The masks and the sort of this file have no branch on a value they are given.

package sntrup761

func negativeMask(x int16) int16 {
	return x >> 15
}

func nonzeroMask(x int16) int16 {
	return negativeMask(x | -x)
}

// minmax puts the smaller value in a and the larger in b, with no branch.
func minmax(a, b *int32) {
	x, y := *a, *b
	swap := int32((int64(y)-int64(x))>>63) & (x ^ y)
	*a = x ^ swap
	*b = y ^ swap
}

// sortUint32 sorts x. Its memory accesses depend on the length of x only.
func sortUint32(x []uint32) {
	signed := make([]int32, len(x))
	for i, v := range x {
		signed[i] = int32(v ^ 0x80000000)
	}
	sortInt32(signed)
	for i, v := range signed {
		x[i] = uint32(v) ^ 0x80000000
	}
}

// sortInt32 is Batcher's merge exchange network.
func sortInt32(x []int32) {
	n := len(x)
	if n < 2 {
		return
	}
	top := 1
	for top < n-top {
		top += top
	}
	for step := top; step >= 1; step >>= 1 {
		i := 0
		for ; i+2*step <= n; i += 2 * step {
			for j := i; j < i+step; j++ {
				minmax(&x[j], &x[j+step])
			}
		}
		for j := i; j < n-step; j++ {
			minmax(&x[j], &x[j+step])
		}
		mergeInt32(x, top, step)
	}
}

// mergeInt32 does the passes of one step whose distance is above the step.
func mergeInt32(x []int32, top, step int) {
	n := len(x)
	i, j := 0, 0
	for far := top; far > step; far >>= 1 {
		if j != i {
			for j != n-far && j != i+step {
				exchange(x, j, far, step)
				j++
			}
			if j != i+step {
				continue
			}
			i += 2 * step
		}
		for ; i+step <= n-far; i += 2 * step {
			for j = i; j < i+step; j++ {
				exchange(x, j, far, step)
			}
		}
		for j = i; j < n-far; j++ {
			exchange(x, j, far, step)
		}
	}
}

// exchange orders x[j+step] against x[j+far], x[j+far/2] and so on above step.
func exchange(x []int32, j, far, step int) {
	a := x[j+step]
	for r := far; r > step; r >>= 1 {
		minmax(&a, &x[j+r])
	}
	x[j+step] = a
}
