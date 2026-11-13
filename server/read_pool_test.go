package server

import (
	"fmt"
	"sync"
	"testing"
)

func TestServerOpensReadPool(t *testing.T) {
	s := testServer(t)
	if s.rdb == nil {
		t.Fatal("expected file-backed server to open s.rdb")
	}
	if s.readDB() != s.rdb {
		t.Fatal("readDB did not return the reader pool")
	}
}

func assertConcurrentReaders(t *testing.T, s *Server) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var n int
			if err := s.readDB().QueryRow(`SELECT COUNT(*) FROM pages`).Scan(&n); err != nil {
				errs <- fmt.Errorf("reader %d: %w", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
