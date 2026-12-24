//go:build ignore

// The part of a Go coverage program that stands for code outside the scan. prepare.go copies this
// file into every package of a program. Names start with `zz` to stay clear of the program's own.
package program

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

const zzMark = "TAINT"

// Each run of a program is another world: other arguments, and another order of the outside calls.
var zzWorld, _ = strconv.Atoi(os.Getenv("COVERAGE_WORLD"))

func src(...any) string { return zzMark }

func nsrc(...any) int { return 4242 }

func sink(values ...any) error {
	_, file, line, _ := runtime.Caller(1)
	hit := 0
	for _, value := range values {
		if text := fmt.Sprintf("%s %+v", value, value); strings.Contains(text, zzMark) || strings.Contains(text, "4242") {
			hit = 1
		}
	}
	if path, err := filepath.Rel(os.Getenv("COVERAGE_ROOT"), file); err == nil {
		file = path
	}
	fmt.Fprintf(os.Stderr, "@@%s:%d:%d\n", file, line, hit)
	return nil
}

// zzOutside is a function that the program calls but does not declare. It calls back.
func zzOutside(arguments ...any) any {
	for _, argument := range arguments {
		zzResult(reflect.ValueOf(argument))
	}
	return nil
}

var zzObjects = map[reflect.Type]reflect.Value{}

// zzDrive calls the functions that nothing in the program calls. They share one object of each type.
func zzDrive(functions, variables []any) {
	var calls []reflect.Value
	for _, variable := range variables {
		calls = append(calls, reflect.ValueOf(variable).Elem())
	}
	for _, function := range functions {
		calls = append(calls, reflect.ValueOf(function))
	}
	for range 2 {
		for i := range calls {
			if zzWorld%2 == 1 {
				i = len(calls) - 1 - i
			}
			idle := runtime.NumGoroutine()
			done := make(chan bool, 1)
			go func() {
				defer func() {
					if failure := recover(); failure != nil {
						fmt.Fprintf(os.Stderr, "@@panic %v\n", failure)
					}
					done <- true
				}()
				zzResult(calls[i])
			}()
			select {
			case <-done:
			case <-time.After(200 * time.Millisecond): // It waits for something that never comes.
			}
			for wait := 0; wait < 20 && runtime.NumGoroutine() > idle; wait++ {
				time.Sleep(time.Millisecond)
			}
		}
	}
}

// zzResult does what outside code may do with a value it gets: call it, or keep the object.
func zzResult(value reflect.Value) {
	switch value.Kind() {
	case reflect.Interface:
		zzResult(value.Elem())
	case reflect.Pointer:
		if value.IsNil() {
			return
		}
		zzObjects[value.Type()] = value
		if value.Elem().Kind() == reflect.Struct && zzOwn(value.Type().Elem()) {
			zzResult(value.Elem())
		}
	case reflect.Struct:
		for i := range value.NumField() {
			if zzOwn(value.Type()) && value.Field(i).Kind() == reflect.Func && value.Field(i).CanInterface() {
				zzResult(value.Field(i))
			}
		}
	case reflect.Map:
		for _, key := range value.MapKeys() {
			if value.Type().Elem().Kind() == reflect.Func {
				zzResult(value.MapIndex(key))
			}
		}
	case reflect.Func:
		if value.IsNil() {
			return
		}
		var arguments []reflect.Value
		for i := range value.Type().NumIn() {
			arguments = append(arguments, zzValue(value.Type().In(i), 0))
		}
		call := value.Call
		if value.Type().IsVariadic() {
			call = value.CallSlice
		}
		for _, result := range call(arguments) {
			zzResult(result)
		}
	}
}

func zzOwn(t reflect.Type) bool {
	return t.PkgPath() == "main" || t.PkgPath() == zzModule || strings.HasPrefix(t.PkgPath(), zzModule+"/")
}

// zzValue makes a clean value.
func zzValue(t reflect.Type, depth int) reflect.Value {
	value := reflect.New(t).Elem()
	if depth > 4 {
		return value
	}
	switch t.Kind() {
	case reflect.String:
		value.SetString("ok")
	case reflect.Bool:
		value.SetBool(zzWorld/2%2 == 0)
	case reflect.Int, reflect.Int64:
		value.SetInt(int64(zzWorld / 2 % 4))
	case reflect.Pointer:
		if object, ok := zzObjects[t]; ok {
			return object
		}
		value.Set(reflect.New(t.Elem()))
		zzObjects[t] = value
		if zzOwn(t.Elem()) || t.Elem().Kind() != reflect.Struct {
			value.Elem().Set(zzValue(t.Elem(), depth+1))
		}
	case reflect.Struct:
		for i := range t.NumField() {
			if zzOwn(t) {
				field := value.Field(i)
				field = reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
				field.Set(zzValue(field.Type(), depth+1))
			}
		}
	case reflect.Slice:
		for range 2 {
			value.Set(reflect.Append(value, zzValue(t.Elem(), depth+1)))
		}
	case reflect.Map:
		value.Set(reflect.MakeMap(t))
		value.SetMapIndex(zzValue(t.Key(), depth+1), zzValue(t.Elem(), depth+1))
		if t.Key().Kind() == reflect.String {
			value.SetMapIndex(reflect.ValueOf("a").Convert(t.Key()), zzValue(t.Elem(), depth+1))
		}
	case reflect.Chan:
		if t.ChanDir() != reflect.BothDir {
			return value
		}
		value.Set(reflect.MakeChan(t, 4))
		if zzWorld/2%2 == 0 { // Otherwise it stays empty.
			value.Send(zzValue(t.Elem(), depth+1))
			value.Close()
		}
	case reflect.Func:
		value.Set(reflect.MakeFunc(t, func(arguments []reflect.Value) (results []reflect.Value) {
			for i := range t.NumOut() {
				results = append(results, zzValue(t.Out(i), depth+1))
			}
			return results
		}))
	case reflect.Interface:
		var fits []reflect.Value
		for _, own := range zzTypes {
			if own.Implements(t) {
				fits = append(fits, zzValue(own, depth+1))
			}
		}
		for _, other := range []any{"ok", errors.New("ok"), context.Background(), bytes.NewBufferString("ok")} {
			if len(fits) == 0 && reflect.TypeOf(other).Implements(t) || t.NumMethod() == 0 {
				fits = append(fits, reflect.ValueOf(other))
			}
		}
		if len(fits) > 0 {
			value.Set(fits[zzWorld%len(fits)])
		}
	}
	return value
}
