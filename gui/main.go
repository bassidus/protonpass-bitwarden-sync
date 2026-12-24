// Command protonpass-bitwarden-sync is a graphical app for moving logins
// between Bitwarden and Proton Pass, and for removing duplicates. It serves
// its interface to the local web browser and is a single static binary.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var version = "dev"

func main() {
	noBrowser := flag.Bool("no-browser", false, "print the address instead of opening a browser")
	port := flag.Int("port", 0, "port to use on 127.0.0.1 (default: any free port)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if err := serve(*port, !*noBrowser); err != nil {
		fmt.Fprintln(os.Stderr, "Could not start:", err)
		os.Exit(1)
	}
}

func serve(port int, browser bool) error {
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	s := newServer(ln.Addr().String())
	hs := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	failed := make(chan error, 1)
	go func() { failed <- hs.Serve(ln) }()

	// The code is in the fragment, which browsers never send anywhere.
	url := "http://" + s.host + "/#" + s.code
	if browser && openBrowser(url) {
		fmt.Println("The app is open in your web browser. If you can't see it, open this address:")
	} else {
		fmt.Println("Open this address in a web browser on this computer:")
	}
	fmt.Printf("\n  %s\n\nIt works once. Press Ctrl+C here to quit.\n", url)

	signals, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	// Don't linger in the background if nobody ever opens the page.
	unused := time.AfterFunc(15*time.Minute, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.code != "" {
			s.stop()
		}
	})
	defer unused.Stop()

	select {
	case err := <-failed:
		return err
	case <-signals.Done():
		s.stop()
	case <-s.quit:
	}
	ctx, done := context.WithTimeout(context.Background(), 2*time.Second)
	defer done()
	hs.Shutdown(ctx)
	return nil
}

// openBrowser tries the ways different desktops open a link, and reports
// whether one seems to have worked.
func openBrowser(url string) bool {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" && os.Getenv("WSL_DISTRO_NAME") == "" {
		return false // no desktop: xdg-open might start a text browser here
	}
	commands := []string{"xdg-open", "gio open", "wslview", "sensible-browser", "x-www-browser",
		"firefox", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "brave-browser"}
	for _, c := range commands {
		args := append(strings.Fields(c), url)
		cmd := exec.Command(args[0], args[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // survive Ctrl+C
		if cmd.Start() != nil {
			continue
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err == nil {
				return true
			}
		case <-time.After(4 * time.Second):
			return true // still running, so it's the browser itself
		}
	}
	return false
}
