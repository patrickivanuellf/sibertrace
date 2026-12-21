package apk

import "sibertrace/pkg/models"

// emitProgress mengirim event tanpa pernah memblokir. Jika channel penuh atau nil, event dibuang.
func emitProgress(ch chan<- models.ProgressEvent, ev models.ProgressEvent) {
	if ch == nil {
		return
	}
	select {
	case ch <- ev:
	default:
	}
}
