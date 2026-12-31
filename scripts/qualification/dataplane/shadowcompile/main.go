// Command shadowcompile reads restricted UDP signatures on stdin and
// emits one complete binary GFS1 image on stdout.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rkislov/gfw/internal/shadowips"
)

func run(args []string, src io.Reader, dst io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: shadowcompile < rules > image.gfs")
	}
	image, err := shadowips.Compile(src)
	if err != nil {
		return err
	}
	n, err := dst.Write(image)
	if err == nil && n != len(image) {
		return io.ErrShortWrite
	}
	return err
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "shadowcompile:", err)
		os.Exit(1)
	}
}
