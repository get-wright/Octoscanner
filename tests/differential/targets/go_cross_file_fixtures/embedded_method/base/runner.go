package base

import "os"

type FileReader struct{}

func (FileReader) ReadPath(path string) ([]byte, error) {
	return os.ReadFile(path)
}
