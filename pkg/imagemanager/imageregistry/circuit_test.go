// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package imageregistry

import (
	"testing"
	"time"
)

func TestHalfOpen(t *testing.T) {
	var c circuit
	now := time.Now()
	for i := 0; i < 3; i++ {
		if !c.allow(now) {
			t.Fatal(i)
		}
		c.finish(true, now)
	}
	if c.allow(now) {
		t.Fatal("not open")
	}
	now = now.Add(6 * time.Second)
	if !c.allow(now) || c.allow(now) {
		t.Fatal("expected one probe")
	}
	c.finish(false, now)
	if !c.allow(now) {
		t.Fatal("not closed")
	}
}
