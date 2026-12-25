// Copyright 2026 Chainguard, Inc.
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

package container

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fgetACLAttributes asks the kernel for the attributes of the open file f that
// checkNoACL needs. It returns what fgetattrlist(2) writes.
func fgetACLAttributes(f *os.File) ([]byte, error) {
	list := unix.Attrlist{
		Bitmapcount: unix.ATTR_BIT_MAP_COUNT,
		Commonattr:  attrReturned | attrUUID | attrACL,
	}
	attrs := make([]byte, 4096)                                 // more than the longest list needs
	_, _, errno := unix.Syscall6(unix.SYS_FGETATTRLIST, f.Fd(), //nolint:staticcheck // x/sys/unix has no wrapper for this call
		uintptr(unsafe.Pointer(&list)),                          // #nosec G103 - the system call takes pointers
		uintptr(unsafe.Pointer(&attrs[0])), uintptr(len(attrs)), // #nosec G103
		0, 0)
	if errno != 0 {
		return nil, os.NewSyscallError("fgetattrlist", errno)
	}
	return attrs, nil
}
