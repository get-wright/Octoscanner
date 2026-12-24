// Prepares the Go programs of tests/coverage so that scripts/check_coverage_answers.py can run them.
//
//	go run prepare.go . run <folder> <package path>    adds what a whole module needs to run
//	go run prepare.go . part <folder> <package path>   the same for a package without a main
//	go run prepare.go . rule <folder> -                only checks the types
//
// The dot is the folder of runtime.go. The other arguments repeat. Prints `<folder>\t<message>` for
// each problem, and `<folder>\t!<file>` for each file that is not part of the build on this system.
package main

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type source struct {
	folder string
	files  []*ast.File
	names  *token.FileSet
}

func main() {
	runtime, err := os.ReadFile(filepath.Join(os.Args[1], "runtime.go"))
	check(err)
	_, body, _ := strings.Cut(string(runtime), "\npackage program\n")
	std := importer.ForCompiler(token.NewFileSet(), "source", nil)
	for rest := os.Args[2:]; len(rest) > 0; rest = rest[3:] {
		mode, root, path := rest[0], rest[1], rest[2]
		packages := read(root)
		if mode == "rule" {
			for _, p := range packages {
				checkTypes(root, p, std)
			}
			continue
		}
		prepare(root, path, packages, body, mode == "part")
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// read parses the packages of a program, by folder.
func read(root string) []*source {
	packages := map[string]*source{}
	check(filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		folder, name := filepath.Split(path)
		if built, err := build.Default.MatchFile(folder, name); err == nil && !built {
			relative, _ := filepath.Rel(root, path)
			fmt.Printf("%s\t!%s\n", root, relative)
			return nil
		}
		if packages[folder] == nil {
			packages[folder] = &source{folder: folder, names: token.NewFileSet()}
		}
		p := packages[folder]
		file, err := parser.ParseFile(p.names, path, nil, 0)
		if err != nil {
			fmt.Printf("%s\tdoes not parse: %v\n", root, err)
			return nil
		}
		p.files = append(p.files, file)
		return nil
	}))
	var sorted []*source
	for _, folder := range slices.Sorted(maps.Keys(packages)) {
		sorted = append(sorted, packages[folder])
	}
	return sorted
}

// checkTypes finds mistakes in a program that may use names it does not declare.
func checkTypes(root string, p *source, std types.Importer) {
	config := types.Config{Importer: std, Error: func(err error) {
		if !strings.Contains(err.Error(), "undefined: ") {
			fmt.Printf("%s\tdoes not compile: %v\n", root, err)
		}
	}}
	config.Check("m", p.names, p.files, nil)
}

func prepare(root, path string, packages []*source, body string, part bool) {
	// A function counts as called when its name is used anywhere in the program.
	used := map[string]bool{}
	packageNames := map[string]bool{}
	hasMain := false
	for _, p := range packages {
		for _, file := range p.files {
			packageNames[file.Name.Name] = true
			declared := map[*ast.Ident]bool{file.Name: true}
			ast.Inspect(file, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.FuncDecl:
					declared[node.Name] = true
				case *ast.ValueSpec:
					for _, name := range node.Names {
						declared[name] = true
					}
				case *ast.InterfaceType:
					for _, method := range node.Methods.List {
						for _, name := range method.Names {
							declared[name] = true
						}
					}
				case *ast.Ident:
					if !declared[node] {
						used[node.Name] = true
					}
				}
				return true
			})
			hasMain = hasMain || file.Name.Name == "main"
		}
	}
	var imports, calls string
	for number, p := range packages {
		var own []*ast.File
		for _, file := range p.files {
			if !strings.HasSuffix(p.names.Position(file.Pos()).Filename, "_test.go") {
				own = append(own, file)
			} else if name := file.Name.Name; strings.HasSuffix(name, "_test") {
				text := "package " + name + "\n" + body + "\nconst zzModule = \"\"\n\nvar zzTypes []reflect.Type\n"
				check(os.WriteFile(filepath.Join(p.folder, "zz_runtime_test.go"), []byte(text), 0o644))
			}
		}
		if len(own) == 0 {
			continue
		}
		p.files = own
		driver, ownMain := drive(p, used, packageNames)
		name := own[0].Name.Name
		if name == "main" && !ownMain {
			driver += "\nfunc main() { zzStart() }\n"
		}
		if !hasMain {
			driver += "\nfunc ZzStart() { zzStart() }\n"
			relative, _ := filepath.Rel(root, p.folder)
			imports += fmt.Sprintf("import p%d %q\n", number, strings.TrimSuffix(filepath.Join(path, relative), "/."))
			calls += fmt.Sprintf("\tp%d.ZzStart()\n", number)
		}
		module := fmt.Sprintf("\nconst zzModule = %q\n", path)
		check(os.WriteFile(filepath.Join(p.folder, "zz_runtime.go"), []byte("package "+name+"\n"+body+module), 0o644))
		check(os.WriteFile(filepath.Join(p.folder, "zz_drive.go"), []byte("package "+name+"\n"+driver), 0o644))
	}
	if !hasMain && !part {
		check(os.MkdirAll(filepath.Join(root, "zz"), 0o755))
		text := "package main\n\n" + imports + "\nfunc main() {\n" + calls + "}\n"
		check(os.WriteFile(filepath.Join(root, "zz", "main.go"), []byte(text), 0o644))
	}
}

// drive writes the call of everything in a package that nothing calls, and stubs for its unknown names.
func drive(p *source, used, packageNames map[string]bool) (text string, hasMain bool) {
	known := maps.Clone(packageNames)
	known["src"], known["nsrc"], known["sink"] = true, true, true
	var functions, variables, ownTypes []string
	for _, file := range p.files {
		for _, declaration := range file.Decls {
			switch declaration := declaration.(type) {
			case *ast.FuncDecl:
				name := declaration.Name.Name
				if declaration.Recv == nil {
					known[name] = true
				}
				hasMain = hasMain || name == "main" && p.files[0].Name.Name == "main"
				if used[name] || name == "init" || name == "_" || hasMain || declaration.Type.TypeParams != nil {
					continue
				}
				if declaration.Recv != nil {
					receiver := types.ExprString(declaration.Recv.List[0].Type)
					if strings.Contains(receiver, "[") {
						continue
					}
					name = "(" + receiver + ")." + name
				}
				functions = append(functions, name)
			case *ast.GenDecl:
				for _, spec := range declaration.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						known[spec.Name.Name] = true
						if _, isInterface := spec.Type.(*ast.InterfaceType); !isInterface && spec.TypeParams == nil {
							ownTypes = append(ownTypes, spec.Name.Name, "*"+spec.Name.Name)
						}
					case *ast.ValueSpec:
						for _, name := range spec.Names {
							known[name.Name] = true
							if !used[name.Name] && name.Name != "_" && declaration.Tok == token.VAR {
								variables = append(variables, "&"+name.Name)
							}
						}
					}
				}
			}
		}
	}
	text = "\nimport \"reflect\"\n\nvar zzTypes = []reflect.Type{\n"
	for _, name := range ownTypes {
		text += "\treflect.TypeFor[" + name + "](),\n"
	}
	text += "}\n\nfunc zzStart() {\n\tzzDrive([]any{" + strings.Join(functions, ", ") + "}, []any{" + strings.Join(variables, ", ") + "})\n}\n"
	for name, stub := range stubs(p.files, known) {
		text += "\n" + strings.ReplaceAll(stub, "NAME", name) + "\n"
	}
	return text, hasMain
}

// stubs declares the names that a package uses but does not declare. How a name is used decides
// whether it is a function, a condition or a number.
func stubs(files []*ast.File, known map[string]bool) map[string]string {
	found := map[string]string{}
	for _, file := range files {
		imported := map[string]bool{}
		dot := false
		for _, spec := range file.Imports {
			path := strings.Trim(spec.Path.Value, `"`)
			imported[path[strings.LastIndex(path, "/")+1:]] = true
			if spec.Name != nil {
				imported[spec.Name.Name] = true
				dot = dot || spec.Name.Name == "."
			}
		}
		unknown := map[*ast.Ident]bool{}
		for _, name := range file.Unresolved {
			if !dot && !known[name.Name] && !imported[name.Name] && types.Universe.Lookup(name.Name) == nil {
				unknown[name] = true
			}
		}
		set := func(expression ast.Expr, stub string) {
			if name, ok := expression.(*ast.Ident); ok && unknown[name] {
				found[name.Name] = stub
				delete(unknown, name)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.CallExpr:
				set(node.Fun, "func NAME(arguments ...any) any { return zzOutside(arguments...) }")
			case *ast.IfStmt:
				set(node.Cond, "var NAME = zzWorld/2%2 == 0")
			case *ast.ForStmt:
				set(node.Cond, "var NAME = zzWorld/2%2 == 0")
			}
			return true
		})
		for name := range unknown {
			found[name.Name] = "var NAME = zzWorld / 2 % 4"
		}
	}
	return found
}
