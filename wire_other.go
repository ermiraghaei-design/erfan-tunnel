//go:build !linux

package main

import "errors"

func up(storedLink, string) error { return errors.New("Linux required") }
func down(storedLink) error       { return errors.New("Linux required") }
func stats(st *status)            { st.Issue = "Linux required" }
