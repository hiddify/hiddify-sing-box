package xhttp

import "sync"

// hReleaseAfter gives back a client taken for uploads once the uploads over it are answered.
//
// It was given back as soon as the uploads moved on to another client. A client whose requests are
// used up is closed when nothing runs on it, and so its last upload, sent but not answered yet, failed
// with the connection: that ended the proxied connection, in the middle of a long upload.
func hReleaseAfter(client *XmuxClient, posts *sync.WaitGroup) {
	go func() {
		posts.Wait()
		client.DoneRunning()
	}()
}
