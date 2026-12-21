package models

// ProgressEvent melaporkan tahap pemindaian yang sedang berjalan.
// Dikirim lewat channel opsional; jika channel nil, tidak ada event yang dikirim.
type ProgressEvent struct {
	Stage   string // dns, http, tls, geo, entry
	Done    int
	Total   int
	Message string
}
