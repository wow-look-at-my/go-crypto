// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"sync"
	"time"
)

// rekeyClock asks for new keys when the ones in use are old. Keys that carried no packet stay, as in OpenSSH.
type rekeyClock struct {
	interval time.Duration
	request  func()

	mu    sync.Mutex
	timer *time.Timer
	// used says that the keys carried a packet, and old that their time is over.
	used, old bool
}

// packet notes a packet in either direction.
func (c *rekeyClock) packet() {
	if c.interval <= 0 {
		return
	}
	c.mu.Lock()
	c.used = true
	old := c.old
	c.mu.Unlock()
	if old {
		c.request()
	}
}

// reset starts the time of new keys.
func (c *rekeyClock) reset() {
	if c.interval <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.used, c.old = false, false
	if c.timer == nil {
		c.timer = time.AfterFunc(c.interval, c.expire)
	} else {
		c.timer.Reset(c.interval)
	}
}

func (c *rekeyClock) expire() {
	c.mu.Lock()
	c.old = true
	used := c.used
	c.mu.Unlock()
	if used {
		c.request()
	}
}

func (c *rekeyClock) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
	}
}
