//go:build !linux

package main

import "errors"

func up(storedLink, string) error { return errors.New("Linux required") }
func down(link) error             { return errors.New("Linux required") }
func stats(st *status)            { st.Issue = "Linux required" }
