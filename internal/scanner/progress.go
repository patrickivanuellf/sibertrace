package scanner

import "sibertrace/pkg/models"

// emitProgress mengirim event tanpa memblokir scanner.
func emitProgress(ch chan<- models.ProgressEvent, ev models.ProgressEvent) {
	if ch == nil {
		return
	}
	select {
	case ch <- ev:
	default:
	}
}
