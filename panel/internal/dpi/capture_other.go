//go:build !linux

package dpi

import "errors"

// Capture gibt es nur unter Linux.
func Capture(stop <-chan struct{}, hit func(Key, Hit)) error {
	return errors.New("Mitschnitt nur unter Linux möglich")
}
