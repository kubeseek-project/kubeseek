package contract

// Input contract check (docs/input-contract.md, docs/required-data.md).
//
// The test parses the non-test Go sources of the engine packages
// (observation, facts, operators, engine) and extracts every read of the
// collector inputs: snapshot document, supplement document, inventory rows,
// object properties, supplement fields, admission probes and inventory kinds.
// It is a small flow-insensitive data-flow analysis over the AST (no type
// checker): input roots are recognised by their selectors, values are
// followed through local variables, ranges, type assertions, the `get` path
// helper and per-function summaries (parameters used as maps or as keys are
// instantiated at each call site with the caller's values and literals).
//
// Every extracted read must be covered by an entry of the contract tables in
// docs/input-contract.md; every entry must still be read somewhere; no read
// may touch a path that docs/required-data.md declares maskable; and no read
// may touch a collector projection marker (docs/input-contract.md).
//
// Read notation: `<domain>:<path>`. Segments are joined with "."; a segment
// that is not a plain identifier is written ["..."]. `*` is a key computed at
// run time. In contract patterns `**` matches any number of segments, `?`
// any one segment and `{a,b}` one of the alternatives; a pattern `*` matches
// only a dynamic key. The contract lists the deepest reads (reading a.b.c
// implies reading a.b).
//
// Set KUBESEEK_CONTRACT_DUMP=<file> to write the extracted reads with their
// locations as JSON.

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// contractPackages are the packages whose input reads are under contract;
// pkgDir says where each one lives in the monorepo.
var contractPackages = []string{"observation", "facts", "operators", "engine"}

// entryRoots name the functions whose parameter is a whole input document.
var entryRoots = map[string]map[int]string{
	"observation.ParseSnapshot":        {0: "snapshot"},
	"observation.ParseSupplement":      {0: "supplement"},
	"observation.ParseAdmissionProbes": {0: "probes"},
	"observation.ParseAWSSupplement":   {0: "aws"},
}

// kindMethods are the facts.Index methods whose first argument is an
// inventory kind.
var kindMethods = map[string]bool{"Kind": true, "InNamespace": true, "Find": true, "CollectionComplete": true}

const (
	modeWhole = iota // the key itself
	modeAll          // all segments of strings.Split(key, ".")
	modeInit         // all but the last segment
	modeLast         // the last segment
)

// seg is one path segment: a literal key ("*" when dynamic, "**" widened),
// or a placeholder for a parameter of the function with the given scope.
type seg struct {
	lit   string
	ph    bool
	scope int
	param int
	mode  int
}

func lit(s string) seg { return seg{lit: s} }

var wild = [][]seg{{lit("*")}}

// av is an abstract value: a path below an input root, or below a
// parameter of a function (root == "").
type av struct {
	root  string
	scope int
	param int
	path  []seg
	isMap bool
	via   string
}

func (v av) key() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%d|%d|%v", v.root, v.scope, v.param, v.isMap)
	for _, s := range v.path {
		fmt.Fprintf(&b, "|%s,%v,%d,%d,%d", s.lit, s.ph, s.scope, s.param, s.mode)
	}
	return b.String()
}

func (v av) hasPlaceholder() bool {
	for _, s := range v.path {
		if s.ph {
			return true
		}
	}
	return false
}

type fnInfo struct {
	pkg      *pkgInfo
	file     string
	name     string
	typ      *ast.FuncType
	body     *ast.BlockStmt
	params   []string
	ptypes   map[string]string
	variadic bool
	scope    int
	closure  *env
	entry    map[int]string
	state    int               // 0 new, 1 running, 2 done
	envs     map[ast.Node]*env // block scopes, kept across fixpoint passes
	pending  []av
	pendSeen map[string]bool
	returns  [][]av // by result position
	retSeen  map[string]bool
}

type pkgInfo struct {
	name    string
	funcs   map[string]*fnInfo
	methods map[string][]*fnInfo
	consts  map[string][][]seg
	alias   map[string][]av
	aliasK  map[string]bool
	imports map[string]map[string]string // file -> local name -> import path
}

type env struct {
	parent   *env
	declared map[string]bool
	vals     map[string][]av
	valSeen  map[string]map[string]bool
	keys     map[string][][]seg
	keySeen  map[string]map[string]bool
	splits   map[string][][]seg
	typed    map[string]string
	funcs    map[string]*fnInfo
	idx      map[string]bool // range indexes over lists
	changed  *bool
}

func newEnv(parent *env, changed *bool) *env {
	return &env{parent: parent, declared: map[string]bool{}, vals: map[string][]av{}, valSeen: map[string]map[string]bool{},
		keys: map[string][][]seg{}, keySeen: map[string]map[string]bool{}, splits: map[string][][]seg{},
		typed: map[string]string{}, funcs: map[string]*fnInfo{}, idx: map[string]bool{}, changed: changed}
}

// owner returns the env that declares name (nil: none).
func (e *env) owner(name string) *env {
	for x := e; x != nil; x = x.parent {
		if x.declared[name] {
			return x
		}
	}
	return nil
}

func (e *env) declare(name string) {
	if !e.declared[name] {
		e.declared[name] = true
	}
}

// target is the env a binding of name goes to: its declaring env, else e.
func (e *env) target(name string) *env {
	if o := e.owner(name); o != nil {
		return o
	}
	e.declare(name)
	return e
}

func (e *env) addVals(name string, vs []av) {
	t := e.target(name)
	if t.valSeen[name] == nil {
		t.valSeen[name] = map[string]bool{}
	}
	for _, v := range vs {
		k := v.key()
		if !t.valSeen[name][k] {
			t.valSeen[name][k] = true
			t.vals[name] = append(t.vals[name], v)
			*e.changed = true
		}
	}
}

func (e *env) addKeys(name string, ks [][]seg) {
	t := e.target(name)
	if t.keySeen[name] == nil {
		t.keySeen[name] = map[string]bool{}
	}
	for _, k := range ks {
		kk := av{path: k}.key()
		if !t.keySeen[name][kk] {
			t.keySeen[name][kk] = true
			t.keys[name] = append(t.keys[name], k)
			*e.changed = true
		}
	}
}

func (e *env) lookupVals(name string) []av {
	if o := e.owner(name); o != nil {
		return o.vals[name]
	}
	return nil
}

func (e *env) lookupKeys(name string) ([][]seg, bool) {
	if o := e.owner(name); o != nil {
		k, ok := o.keys[name]
		return k, ok
	}
	return nil, false
}

func (e *env) lookupSplits(name string) [][]seg {
	if o := e.owner(name); o != nil {
		return o.splits[name]
	}
	for x := e; x != nil; x = x.parent {
		if s := x.splits[name]; s != nil {
			return s
		}
	}
	return nil
}

func (e *env) lookupTyped(name string) string {
	for x := e; x != nil; x = x.parent {
		if t, ok := x.typed[name]; ok {
			return t
		}
	}
	return ""
}

func (e *env) lookupFunc(name string) *fnInfo {
	for x := e; x != nil; x = x.parent {
		if f := x.funcs[name]; f != nil {
			return f
		}
		if x.declared[name] {
			return nil
		}
	}
	return nil
}

type analyzer struct {
	names     []string // the analysed packages
	fset      *token.FileSet
	pkgs      map[string]*pkgInfo
	nextScope int
	reads     map[string]map[string]bool // read -> locations
	litFns    map[*ast.FuncLit]*fnInfo
}

type ctx struct {
	a     *analyzer
	fn    *fnInfo
	env   *env
	inLit bool
}

// ---- loading ---------------------------------------------------------------

// pkgDir is the directory of a contract package: observation is the shared
// snapshot reader in the contracts module, the others are engine packages
// next to internal/contract.
func pkgDir(name string) string {
	if name == "observation" {
		return filepath.Join("..", "..", "..", "contracts", "observation")
	}
	return filepath.Join("..", name)
}

func loadAnalyzer(t *testing.T, names []string) *analyzer {
	t.Helper()
	a := &analyzer{names: names, fset: token.NewFileSet(), pkgs: map[string]*pkgInfo{}, litFns: map[*ast.FuncLit]*fnInfo{}}
	for _, name := range names {
		dir := pkgDir(name)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		p := &pkgInfo{name: name, funcs: map[string]*fnInfo{}, methods: map[string][]*fnInfo{}, consts: map[string][][]seg{},
			alias: map[string][]av{}, aliasK: map[string]bool{}, imports: map[string]map[string]string{}}
		for _, e := range entries {
			n := e.Name()
			if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(a.fset, filepath.Join(dir, n), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse %s/%s: %v", dir, n, err)
			}
			imports := map[string]string{}
			for _, im := range f.Imports {
				ip, _ := strconv.Unquote(im.Path.Value)
				local := pathpkg.Base(ip)
				if im.Name != nil {
					local = im.Name.Name
				}
				imports[local] = ip
			}
			p.imports[n] = imports
			for _, d := range f.Decls {
				switch d := d.(type) {
				case *ast.FuncDecl:
					if d.Body == nil {
						continue
					}
					fi := a.newFn(p, n, d.Name.Name, d.Type, d.Body)
					if d.Recv != nil {
						for _, fld := range d.Recv.List {
							for _, id := range fld.Names {
								fi.ptypes[id.Name] = typeName(fld.Type)
							}
						}
						p.methods[d.Name.Name] = append(p.methods[d.Name.Name], fi)
					} else {
						p.funcs[d.Name.Name] = fi
						fi.entry = entryRoots[name+"."+d.Name.Name]
					}
				case *ast.GenDecl:
					for _, s := range d.Specs {
						vs, ok := s.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for i, id := range vs.Names {
							if i < len(vs.Values) {
								if ks := constKeys(vs.Values[i]); ks != nil {
									p.consts[id.Name] = ks
								}
							}
						}
					}
				}
			}
		}
		a.pkgs[name] = p
	}
	return a
}

func (a *analyzer) newFn(p *pkgInfo, file, name string, typ *ast.FuncType, body *ast.BlockStmt) *fnInfo {
	a.nextScope++
	fi := &fnInfo{pkg: p, file: file, name: name, typ: typ, body: body, scope: a.nextScope, ptypes: map[string]string{}}
	if typ.Params != nil {
		for i, fld := range typ.Params.List {
			_, isVar := fld.Type.(*ast.Ellipsis)
			if isVar && i == len(typ.Params.List)-1 {
				fi.variadic = true
			}
			if len(fld.Names) == 0 {
				fi.params = append(fi.params, "_")
				continue
			}
			for _, id := range fld.Names {
				fi.params = append(fi.params, id.Name)
				fi.ptypes[id.Name] = typeName(fld.Type)
			}
		}
	}
	return fi
}

func typeName(x ast.Expr) string {
	switch x := x.(type) {
	case *ast.StarExpr:
		return typeName(x.X)
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}

func constKeys(x ast.Expr) [][]seg {
	switch x := x.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			s, err := strconv.Unquote(x.Value)
			if err == nil {
				return [][]seg{{lit(s)}}
			}
		}
	case *ast.CompositeLit:
		var out [][]seg
		for _, e := range x.Elts {
			bl, ok := e.(*ast.BasicLit)
			if !ok || bl.Kind != token.STRING {
				return nil
			}
			s, err := strconv.Unquote(bl.Value)
			if err != nil {
				return nil
			}
			out = append(out, []seg{lit(s)})
		}
		return out
	}
	return nil
}

// run analyses every function twice: the first round discovers struct
// fields that hold input values (aliases), the second records reads.
func (a *analyzer) run() {
	for round := 0; round < 2; round++ {
		a.reads = map[string]map[string]bool{}
		var all []*fnInfo
		for _, name := range a.names {
			p := a.pkgs[name]
			for _, n := range sortedKeys(p.funcs) {
				all = append(all, p.funcs[n])
			}
			for _, n := range sortedKeys(p.methods) {
				all = append(all, p.methods[n]...)
			}
		}
		for _, f := range all {
			f.state, f.pending, f.pendSeen, f.returns, f.retSeen = 0, nil, nil, nil, nil
		}
		for _, f := range all {
			a.summarize(f)
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (a *analyzer) summarize(fi *fnInfo) {
	if fi.state != 0 {
		return
	}
	fi.state = 1
	fi.envs = map[ast.Node]*env{}
	changed := false
	e := newEnv(fi.closure, &changed)
	for i, p := range fi.params {
		if p == "_" {
			continue
		}
		e.declare(p)
		if root, ok := fi.entry[i]; ok {
			e.vals[p] = []av{{root: root}}
			continue
		}
		e.vals[p] = []av{{scope: fi.scope, param: i}}
		e.keys[p] = [][]seg{{{ph: true, scope: fi.scope, param: i}}}
		if t := fi.ptypes[p]; t != "" {
			e.typed[p] = t
		}
	}
	for p, t := range fi.ptypes {
		if t != "" {
			e.typed[p] = t
		}
	}
	for pass := 0; pass < 8; pass++ {
		changed = false
		c := &ctx{a: a, fn: fi, env: e}
		c.walkBlock(fi.body)
		if !changed {
			break
		}
	}
	fi.state = 2
}

// ---- statements ------------------------------------------------------------

// scope returns a context whose env is the (persistent) child scope of n.
func (c *ctx) scope(n ast.Node) *ctx {
	e := c.fn.envs[n]
	if e == nil {
		e = newEnv(c.env, c.env.changed)
		c.fn.envs[n] = e
	}
	return &ctx{a: c.a, fn: c.fn, env: e, inLit: c.inLit}
}

func (c *ctx) walkBlock(b *ast.BlockStmt) {
	if b == nil {
		return
	}
	c2 := c.scope(b)
	for _, s := range b.List {
		c2.walkStmt(s)
	}
}

func (c *ctx) walkStmt(s ast.Stmt) {
	switch s := s.(type) {
	case nil:
	case *ast.BlockStmt:
		c.walkBlock(s)
	case *ast.ExprStmt:
		c.evalV(s.X)
	case *ast.AssignStmt:
		if s.Tok == token.DEFINE {
			for _, l := range s.Lhs {
				if id := identName(l); id != "" && id != "_" {
					c.env.declare(id)
				}
			}
		}
		c.assign(s.Lhs, s.Rhs)
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			var lhs []ast.Expr
			for _, id := range vs.Names {
				c.env.declare(id.Name)
				lhs = append(lhs, id)
				if t := typeName(vs.Type); t != "" {
					c.env.typed[id.Name] = t
				}
			}
			if len(vs.Values) > 0 {
				c.assign(lhs, vs.Values)
			}
		}
	case *ast.ReturnStmt:
		if call, ok := singleCall(s.Results); ok && numResults(c.fn.typ) > 1 {
			// return f(): the results are f's, position by position
			for i, vs := range c.evalCallMulti(call) {
				if !c.inLit {
					c.addReturns(i, vs)
				}
			}
			return
		}
		for i, r := range s.Results {
			vs := c.evalV(r)
			if !c.inLit {
				c.addReturns(i, vs)
			}
		}
	case *ast.IfStmt:
		c2 := c.scope(s)
		c2.walkStmt(s.Init)
		c2.evalV(s.Cond)
		c2.walkBlock(s.Body)
		c2.walkStmt(s.Else)
	case *ast.ForStmt:
		c2 := c.scope(s)
		c2.walkStmt(s.Init)
		c2.evalV(s.Cond)
		c2.walkStmt(s.Post)
		c2.walkBlock(s.Body)
	case *ast.RangeStmt:
		c.scope(s).rangeStmt(s)
	case *ast.SwitchStmt:
		c2 := c.scope(s)
		c2.walkStmt(s.Init)
		c2.evalV(s.Tag)
		c2.walkBlock(s.Body)
	case *ast.TypeSwitchStmt:
		c2 := c.scope(s)
		c2.walkStmt(s.Init)
		c2.walkStmt(s.Assign)
		c2.walkBlock(s.Body)
	case *ast.CaseClause:
		c2 := c.scope(s)
		for _, x := range s.List {
			c2.evalV(x)
		}
		for _, b := range s.Body {
			c2.walkStmt(b)
		}
	case *ast.SelectStmt:
		c.walkBlock(s.Body)
	case *ast.CommClause:
		c2 := c.scope(s)
		c2.walkStmt(s.Comm)
		for _, b := range s.Body {
			c2.walkStmt(b)
		}
	case *ast.LabeledStmt:
		c.walkStmt(s.Stmt)
	case *ast.GoStmt:
		c.evalV(s.Call)
	case *ast.DeferStmt:
		c.evalV(s.Call)
	case *ast.SendStmt:
		c.evalV(s.Chan)
		c.evalV(s.Value)
	case *ast.IncDecStmt:
		c.evalV(s.X)
	}
}

func (c *ctx) addReturns(pos int, vs []av) {
	fi := c.fn
	if fi.retSeen == nil {
		fi.retSeen = map[string]bool{}
	}
	for len(fi.returns) <= pos {
		fi.returns = append(fi.returns, nil)
	}
	for _, v := range vs {
		if k := fmt.Sprintf("%d#%s", pos, v.key()); !fi.retSeen[k] {
			fi.retSeen[k] = true
			fi.returns[pos] = append(fi.returns[pos], v)
			*c.env.changed = true
		}
	}
}

func singleCall(xs []ast.Expr) (*ast.CallExpr, bool) {
	if len(xs) != 1 {
		return nil, false
	}
	call, ok := xs[0].(*ast.CallExpr)
	return call, ok
}

// numResults counts the declared results of a function type.
func numResults(t *ast.FuncType) int {
	if t == nil || t.Results == nil {
		return 0
	}
	n := 0
	for _, f := range t.Results.List {
		if len(f.Names) == 0 {
			n++
		} else {
			n += len(f.Names)
		}
	}
	return n
}

func identName(x ast.Expr) string {
	if id, ok := x.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func isPkgCall(x *ast.CallExpr, pkg, name string) bool {
	sel, ok := x.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == name && identName(sel.X) == pkg
}

func (c *ctx) assign(lhs, rhs []ast.Expr) {
	if len(rhs) == 1 && len(lhs) >= 1 {
		r := rhs[0]
		if lit, ok := r.(*ast.FuncLit); ok && len(lhs) == 1 {
			if id := identName(lhs[0]); id != "" && id != "_" {
				c.bindClosure(id, lit)
				return
			}
		}
		if call, ok := r.(*ast.CallExpr); ok && isPkgCall(call, "strings", "Split") && len(call.Args) == 2 {
			c.evalV(call.Args[0])
			if id := identName(lhs[0]); id != "" && id != "_" {
				t := c.env.target(id)
				t.splits[id] = append(t.splits[id], c.keyEval(call.Args[0])...)
			}
			return
		}
		if call, ok := r.(*ast.CallExpr); ok && len(lhs) > 1 {
			// a, b := f(): bind each result position
			multi := c.evalCallMulti(call)
			for i, l := range lhs {
				if i < len(multi) {
					c.bind(l, r, multi[i])
				}
			}
			return
		}
		// v := x / v, ok := m[k] / v, ok := x.(T): the first gets the value
		c.bind(lhs[0], r, c.evalV(r))
		return
	}
	for i := range lhs {
		if i < len(rhs) {
			c.bind(lhs[i], rhs[i], c.evalV(rhs[i]))
		}
	}
}

func (c *ctx) bind(l, r ast.Expr, vs []av) {
	switch l := l.(type) {
	case *ast.Ident:
		if l.Name == "_" {
			return
		}
		vs = c.widen(l.Name, r, vs)
		c.env.addVals(l.Name, vs)
		if ks := c.knownKeys(r); ks != nil {
			c.env.addKeys(l.Name, ks)
		}
		if t := c.exprType(r); t != "" {
			c.env.target(l.Name).typed[l.Name] = t
		}
	case *ast.SelectorExpr:
		if conc := concrete(vs); len(conc) > 0 {
			c.a.addAlias(c.fn.pkg, l.Sel.Name, conc)
		}
	case *ast.IndexExpr, *ast.StarExpr:
		// a store, not a read
	}
}

func concrete(vs []av) []av {
	var out []av
	for _, v := range vs {
		if v.root != "" && !v.hasPlaceholder() {
			out = append(out, v)
		}
	}
	return out
}

func (a *analyzer) addAlias(p *pkgInfo, field string, vs []av) {
	for _, v := range vs {
		k := field + "#" + v.key()
		if !p.aliasK[k] {
			p.aliasK[k] = true
			v.via = ""
			p.alias[field] = append(p.alias[field], v)
		}
	}
}

// widen replaces a self-referential descent (x = x[k]) by `**`.
func (c *ctx) widen(name string, r ast.Expr, vs []av) []av {
	mentions := false
	ast.Inspect(r, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			mentions = true
		}
		return !mentions
	})
	if !mentions {
		return vs
	}
	existing := c.env.lookupVals(name)
	out := make([]av, 0, len(vs))
	for _, v := range vs {
		for _, ex := range existing {
			if ex.root == v.root && ex.scope == v.scope && ex.param == v.param && len(v.path) > len(ex.path) && samePrefix(ex.path, v.path) {
				v.path = append(append([]seg(nil), ex.path...), lit("**"))
				break
			}
		}
		out = append(out, v)
	}
	return out
}

func samePrefix(p, q []seg) bool {
	for i := range p {
		if p[i] != q[i] {
			return false
		}
	}
	return true
}

func (c *ctx) exprType(r ast.Expr) string {
	switch r := r.(type) {
	case *ast.SelectorExpr:
		switch r.Sel.Name {
		case "Snapshot", "Supplement":
			return r.Sel.Name
		}
	case *ast.UnaryExpr:
		return c.exprType(r.X)
	case *ast.CompositeLit:
		return typeName(r.Type)
	case *ast.Ident:
		return c.env.lookupTyped(r.Name)
	}
	return ""
}

// knownKeys returns the string values an expression may hold, nil when
// unknown.
func (c *ctx) knownKeys(r ast.Expr) [][]seg {
	ks := constKeys(r)
	if ks == nil {
		ks = c.keyEval(r)
	}
	// "" is a zero value awaiting assignment, not a key
	var out [][]seg
	for _, k := range ks {
		if len(k) == 1 && !k[0].ph && (k[0].lit == "*" || k[0].lit == "") {
			continue
		}
		out = append(out, k)
	}
	return out
}

func (c *ctx) bindClosure(name string, lit *ast.FuncLit) {
	fi := c.a.litFns[lit]
	if fi == nil {
		fi = c.a.newFn(c.fn.pkg, c.fn.file, c.fn.name+"."+name, lit.Type, lit.Body)
		c.a.litFns[lit] = fi
	}
	fi.closure = c.env
	fi.state, fi.pending, fi.pendSeen, fi.returns, fi.retSeen = 0, nil, nil, nil, nil
	c.env.target(name).funcs[name] = fi
}

func (c *ctx) rangeStmt(s *ast.RangeStmt) {
	xs := c.evalV(s.X)
	if s.Tok == token.DEFINE {
		for _, x := range []ast.Expr{s.Key, s.Value} {
			if id := identName(x); id != "" && id != "_" {
				c.env.declare(id)
			}
		}
		// the key of a range over a list (not a map) is a position
		overMap := false
		for _, v := range xs {
			overMap = overMap || v.isMap
		}
		if id := identName(s.Key); id != "" && id != "_" && len(xs) > 0 && !overMap {
			c.env.idx[id] = true
		}
	}
	if id := identName(s.Value); id != "" && id != "_" {
		vs := make([]av, 0, len(xs))
		for _, v := range xs {
			nv := v
			nv.path = append([]seg(nil), v.path...)
			if v.isMap && !endsWide(v.path) {
				nv.path = append(nv.path, lit("*"))
			}
			nv.isMap = false
			vs = append(vs, nv)
		}
		c.env.addVals(id, vs)
		if ks := c.rangeKeys(s.X); ks != nil {
			c.env.addKeys(id, ks)
		}
	}
	c.walkBlock(s.Body)
}

func (c *ctx) rangeKeys(x ast.Expr) [][]seg {
	if ks := constKeys(x); ks != nil {
		return ks
	}
	switch x := x.(type) {
	case *ast.Ident:
		if ks, ok := c.env.lookupKeys(x.Name); ok {
			return ks
		}
		return c.fn.pkg.consts[x.Name]
	case *ast.ParenExpr:
		return c.rangeKeys(x.X)
	}
	return nil
}

func endsWide(p []seg) bool { return len(p) > 0 && p[len(p)-1].lit == "**" }

// ---- expressions -----------------------------------------------------------

func (c *ctx) evalV(x ast.Expr) []av {
	switch x := x.(type) {
	case nil:
		return nil
	case *ast.ParenExpr:
		return c.evalV(x.X)
	case *ast.StarExpr:
		return c.evalV(x.X)
	case *ast.UnaryExpr:
		return c.evalV(x.X)
	case *ast.TypeAssertExpr:
		vs := c.evalV(x.X)
		if x.Type == nil {
			return vs
		}
		_, isMap := x.Type.(*ast.MapType)
		out := make([]av, len(vs))
		for i, v := range vs {
			v.isMap = isMap
			out[i] = v
		}
		return out
	case *ast.Ident:
		return c.env.lookupVals(x.Name)
	case *ast.SelectorExpr:
		if r := c.rootOf(x); r != nil {
			return r
		}
		if c.isImport(identName(x.X)) {
			return nil
		}
		c.evalV(x.X)
		return c.fn.pkg.alias[x.Sel.Name]
	case *ast.IndexExpr:
		base := c.evalV(x.X)
		c.evalV(x.Index)
		if len(base) == 0 {
			return nil
		}
		if c.isListIndex(x.Index) {
			out := make([]av, len(base))
			for i, v := range base {
				v.isMap = false
				out[i] = v
			}
			return out
		}
		out := extend(base, c.keyEval(x.Index))
		c.record(out)
		return out
	case *ast.IndexListExpr:
		c.evalV(x.X)
		return nil
	case *ast.SliceExpr:
		c.evalV(x.Low)
		c.evalV(x.High)
		c.evalV(x.Max)
		return c.evalV(x.X)
	case *ast.CallExpr:
		return c.evalCall(x)
	case *ast.CompositeLit:
		for _, e := range x.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				vs := c.evalV(kv.Value)
				c.evalV(kv.Key)
				if k := identName(kv.Key); k != "" {
					if conc := concrete(vs); len(conc) > 0 {
						c.a.addAlias(c.fn.pkg, k, conc)
					}
				}
				continue
			}
			c.evalV(e)
		}
		return nil
	case *ast.KeyValueExpr:
		c.evalV(x.Key)
		return c.evalV(x.Value)
	case *ast.BinaryExpr:
		c.evalV(x.X)
		c.evalV(x.Y)
		return nil
	case *ast.FuncLit:
		c.inlineLit(x)
		return nil
	}
	return nil
}

// isListIndex reports whether an index expression is a list position (an
// integer literal, a range index over a list, arithmetic on those or len)
// rather than a map key.
func (c *ctx) isListIndex(x ast.Expr) bool {
	switch x := x.(type) {
	case *ast.BasicLit:
		return x.Kind == token.INT
	case *ast.ParenExpr:
		return c.isListIndex(x.X)
	case *ast.Ident:
		if o := c.env.owner(x.Name); o != nil {
			return o.idx[x.Name]
		}
	case *ast.BinaryExpr:
		return c.isListIndex(x.X) || c.isListIndex(x.Y)
	case *ast.CallExpr:
		return identName(x.Fun) == "len"
	}
	return false
}

// inlineLit walks a function literal that is not bound to a name (a
// callback) as part of the enclosing function.
func (c *ctx) inlineLit(lit *ast.FuncLit) {
	c2 := c.scope(lit)
	c2.inLit = true
	child := c2.env
	if lit.Type.Params != nil {
		for _, fld := range lit.Type.Params.List {
			for _, id := range fld.Names {
				child.declare(id.Name)
				if t := typeName(fld.Type); t != "" {
					child.typed[id.Name] = t
				}
			}
		}
	}
	c2.walkBlock(lit.Body)
}

func (c *ctx) isImport(name string) bool {
	if name == "" || c.env.owner(name) != nil {
		return false
	}
	_, ok := c.fn.pkg.imports[c.fn.file][name]
	return ok
}

func (c *ctx) ourPkg(name string) *pkgInfo {
	if !c.isImport(name) {
		return nil
	}
	ip := c.fn.pkg.imports[c.fn.file][name]
	if !strings.HasPrefix(ip, "github.com/kubeseek-project/kubeseek/engine/internal/") && !strings.HasPrefix(ip, "github.com/kubeseek-project/kubeseek/contracts/") {
		return nil
	}
	return c.a.pkgs[pathpkg.Base(ip)]
}

func isSel(x ast.Expr, name string) bool {
	s, ok := x.(*ast.SelectorExpr)
	return ok && s.Sel.Name == name
}

func (c *ctx) typedAs(x ast.Expr, names ...string) bool {
	t := c.exprType(x)
	for _, n := range names {
		if t == n {
			return true
		}
	}
	return false
}

// rootOf recognises the input roots.
func (c *ctx) rootOf(x *ast.SelectorExpr) []av {
	switch x.Sel.Name {
	case "Properties":
		return []av{{root: "properties"}}
	case "Fields":
		if isSel(x.X, "Supplement") || c.typedAs(x.X, "SupplementItem", "Supplement") {
			return []av{{root: "field"}}
		}
	case "Doc":
		if isSel(x.X, "Snapshot") || c.typedAs(x.X, "Snapshot") {
			return []av{{root: "snapshot"}}
		}
		if isSel(x.X, "Supplement") || c.typedAs(x.X, "Supplement") {
			return []av{{root: "supplement"}}
		}
	case "Row":
		switch {
		case c.typedAs(x.X, "SupplementItem"):
			return []av{{root: "item"}}
		case c.typedAs(x.X, "Collection"):
			return []av{{root: "snapshot", path: []seg{lit("inventory"), lit("collections"), lit("*")}}}
		}
		return []av{{root: "row"}}
	}
	return nil
}

func extend(base []av, alts [][]seg) []av {
	var out []av
	for _, b := range base {
		for _, alt := range alts {
			nv := b
			nv.isMap = false
			if endsWide(b.path) {
				nv.path = b.path
			} else {
				nv.path = append(append([]seg(nil), b.path...), alt...)
			}
			out = append(out, nv)
			if len(out) >= 256 {
				return out
			}
		}
	}
	return out
}

func (c *ctx) record(vs []av) {
	for _, v := range vs {
		if len(v.path) == 0 {
			continue
		}
		if v.root == "" || v.hasPlaceholder() {
			fi := c.fn
			if fi.pendSeen == nil {
				fi.pendSeen = map[string]bool{}
			}
			if k := v.key(); !fi.pendSeen[k] {
				fi.pendSeen[k] = true
				fi.pending = append(fi.pending, v)
				*c.env.changed = true
			}
			continue
		}
		read := render(v)
		if read == "" {
			continue
		}
		loc := c.fn.pkg.name + "/" + c.fn.file + ":" + c.fn.name
		if v.via != "" && v.via != c.fn.name {
			loc += " (via " + v.via + ")"
		}
		if c.a.reads[read] == nil {
			c.a.reads[read] = map[string]bool{}
		}
		c.a.reads[read][loc] = true
	}
}

// evalCall evaluates a call used as a single value (its first result).
func (c *ctx) evalCall(x *ast.CallExpr) []av {
	if m := c.evalCallMulti(x); len(m) > 0 {
		return m[0]
	}
	return nil
}

// evalCallMulti evaluates a call and returns its results by position.
func (c *ctx) evalCallMulti(x *ast.CallExpr) [][]av {
	args := make([][]av, len(x.Args))
	for i, a := range x.Args {
		args[i] = c.evalV(a)
	}
	switch f := x.Fun.(type) {
	case *ast.Ident:
		switch f.Name {
		case "get":
			if len(x.Args) == 0 || c.env.lookupFunc("get") != nil {
				break
			}
			out := args[0]
			for i := 1; i < len(x.Args); i++ {
				out = extend(out, c.keyEval(x.Args[i]))
			}
			c.record(out)
			return [][]av{out}
		case "append":
			// the result is a list: its elements are the appended values
			var out []av
			for _, a := range args {
				for _, v := range a {
					v.isMap = false
					out = append(out, v)
				}
			}
			return [][]av{out}
		case "len", "cap", "make", "new", "delete", "panic", "print", "println", "copy", "min", "max", "clear":
			return nil
		}
		if fi := c.env.lookupFunc(f.Name); fi != nil {
			return c.callFn(fi, x, args)
		}
		if c.env.owner(f.Name) != nil {
			return nil
		}
		if fi := c.fn.pkg.funcs[f.Name]; fi != nil {
			return c.callFn(fi, x, args)
		}
	case *ast.SelectorExpr:
		if p := c.ourPkg(identName(f.X)); p != nil {
			if fi := p.funcs[f.Sel.Name]; fi != nil {
				return c.callFn(fi, x, args)
			}
			return nil
		}
		if c.isImport(identName(f.X)) {
			return nil
		}
		c.evalV(f.X)
		if kindMethods[f.Sel.Name] && len(x.Args) >= 1 {
			c.record(extend([]av{{root: "kind"}}, c.keyEval(x.Args[0])))
		}
		// a method: every method of that name in the contract packages
		var out [][]av
		for _, name := range c.a.names {
			for _, fi := range c.a.pkgs[name].methods[f.Sel.Name] {
				for i, vs := range c.callFn(fi, x, args) {
					for len(out) <= i {
						out = append(out, nil)
					}
					out[i] = append(out[i], vs...)
				}
			}
		}
		return out
	case *ast.FuncLit:
		c.inlineLit(f)
	default:
		c.evalV(x.Fun)
	}
	return nil
}

func (c *ctx) callFn(fi *fnInfo, x *ast.CallExpr, args [][]av) [][]av {
	c.a.summarize(fi)
	n := len(fi.params)
	argV := func(i int) []av {
		if fi.variadic && i == n-1 {
			var out []av
			for j := i; j < len(args); j++ {
				out = append(out, args[j]...)
			}
			return out
		}
		if i < len(args) {
			return args[i]
		}
		return nil
	}
	argK := func(i int) [][]seg {
		if fi.variadic && i == n-1 && !x.Ellipsis.IsValid() {
			var out [][]seg
			for j := i; j < len(x.Args); j++ {
				out = append(out, c.keyEval(x.Args[j])...)
			}
			return out
		}
		if i < len(x.Args) {
			// a string list passed whole (ranged over by the callee)
			if _, isList := x.Args[i].(*ast.CompositeLit); isList {
				if ks := constKeys(x.Args[i]); ks != nil {
					return ks
				}
			}
			return c.keyEval(x.Args[i])
		}
		return wild
	}
	c.record(c.instantiate(fi, fi.pending, argV, argK))
	out := make([][]av, len(fi.returns))
	for i, vs := range fi.returns {
		out[i] = c.instantiate(fi, vs, argV, argK)
	}
	return out
}

// instantiate rewrites a callee's summary values in the caller: parameter
// bases become the argument values, key placeholders the argument keys.
func (c *ctx) instantiate(fi *fnInfo, list []av, argV func(int) []av, argK func(int) [][]seg) []av {
	var out []av
	for _, v := range list {
		var bases []av
		if v.root == "" && v.scope == fi.scope {
			bases = argV(v.param)
		} else {
			bases = []av{{root: v.root, scope: v.scope, param: v.param}}
		}
		alts := [][]seg{{}}
		for _, s := range v.path {
			var opts [][]seg
			if s.ph && s.scope == fi.scope {
				opts = substSeg(s, argK(s.param))
			} else {
				opts = [][]seg{{s}}
			}
			alts = cross(alts, opts)
		}
		via := v.via
		if via == "" {
			via = fi.name
		}
		for _, b := range bases {
			for _, alt := range alts {
				nv := av{root: b.root, scope: b.scope, param: b.param, isMap: v.isMap, via: via}
				if b.via != "" {
					nv.via = b.via
				}
				if endsWide(b.path) {
					nv.path = b.path
				} else {
					nv.path = append(append([]seg(nil), b.path...), alt...)
				}
				out = append(out, nv)
				if len(out) >= 512 {
					return out
				}
			}
		}
	}
	return out
}

func cross(a, b [][]seg) [][]seg {
	var out [][]seg
	for _, x := range a {
		for _, y := range b {
			out = append(out, append(append([]seg(nil), x...), y...))
			if len(out) >= 64 {
				return out
			}
		}
	}
	return out
}

func substSeg(s seg, args [][]seg) [][]seg {
	if len(args) == 0 {
		return wild
	}
	var out [][]seg
	for _, alt := range args {
		if len(alt) != 1 {
			if s.mode == modeWhole {
				out = append(out, alt)
			} else {
				out = append(out, []seg{lit("*")})
			}
			continue
		}
		a := alt[0]
		switch {
		case a.ph:
			switch {
			case s.mode == modeWhole:
				out = append(out, []seg{a})
			case a.mode == modeWhole:
				a.mode = s.mode
				out = append(out, []seg{a})
			default:
				out = append(out, []seg{lit("*")})
			}
		case a.lit == "*":
			out = append(out, []seg{lit("*")})
		default:
			out = append(out, applyMode(a.lit, s.mode))
		}
	}
	return out
}

func applyMode(s string, mode int) []seg {
	parts := strings.Split(s, ".")
	var sel []string
	switch mode {
	case modeWhole:
		return []seg{lit(s)}
	case modeAll:
		sel = parts
	case modeInit:
		sel = parts[:len(parts)-1]
	case modeLast:
		sel = parts[len(parts)-1:]
	}
	out := make([]seg, len(sel))
	for i, p := range sel {
		out[i] = lit(p)
	}
	return out
}

// keyEval returns the alternatives of a key expression (each a segment
// sequence; most are one segment).
func (c *ctx) keyEval(x ast.Expr) [][]seg {
	switch x := x.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			if s, err := strconv.Unquote(x.Value); err == nil {
				return [][]seg{{lit(s)}}
			}
		}
	case *ast.ParenExpr:
		return c.keyEval(x.X)
	case *ast.Ident:
		if sp := c.env.lookupSplits(x.Name); sp != nil {
			return withMode(sp, modeAll)
		}
		if ks, ok := c.env.lookupKeys(x.Name); ok && len(ks) > 0 {
			return ks
		}
		if c.env.owner(x.Name) == nil {
			if ks := c.fn.pkg.consts[x.Name]; ks != nil && len(ks) == 1 {
				return ks
			}
		}
	case *ast.SelectorExpr:
		if p := c.ourPkg(identName(x.X)); p != nil {
			if ks := p.consts[x.Sel.Name]; len(ks) == 1 {
				return ks
			}
		}
	case *ast.IndexExpr:
		if id := identName(x.X); id != "" {
			if sp := c.env.lookupSplits(id); sp != nil {
				return withMode(sp, modeLast)
			}
		}
	case *ast.SliceExpr:
		if id := identName(x.X); id != "" {
			if sp := c.env.lookupSplits(id); sp != nil {
				if x.High != nil {
					return withMode(sp, modeInit)
				}
				return withMode(sp, modeAll)
			}
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			l, r := c.keyEval(x.X), c.keyEval(x.Y)
			if len(l) == 1 && len(r) == 1 && len(l[0]) == 1 && len(r[0]) == 1 && !l[0][0].ph && !r[0][0].ph &&
				l[0][0].lit != "*" && r[0][0].lit != "*" {
				return [][]seg{{lit(l[0][0].lit + r[0][0].lit)}}
			}
		}
	}
	return wild
}

func withMode(sp [][]seg, mode int) [][]seg {
	var out [][]seg
	for _, alt := range sp {
		if len(alt) != 1 {
			out = append(out, []seg{lit("*")})
			continue
		}
		a := alt[0]
		switch {
		case a.ph && a.mode == modeWhole:
			a.mode = mode
			out = append(out, []seg{a})
		case a.ph || a.lit == "*":
			out = append(out, []seg{lit("*")})
		default:
			out = append(out, applyMode(a.lit, mode))
		}
	}
	return out
}

// ---- rendering and matching ------------------------------------------------

var plainSeg = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// render canonicalises a concrete read: inventory rows, properties,
// supplement items and fields get their own domains.
func render(v av) string {
	root := v.root
	segs := make([]string, len(v.path))
	for i, s := range v.path {
		segs[i] = s.lit
	}
	canon := func(r string, n int) {
		if len(segs) > n {
			root, segs = r, segs[n:]
		}
	}
	if root == "snapshot" && len(segs) >= 2 && segs[0] == "inventory" && segs[1] == "resources" {
		canon("row", 2)
	}
	if root == "row" && len(segs) >= 1 && segs[0] == "properties" {
		canon("properties", 1)
	}
	if root == "supplement" && len(segs) >= 1 && segs[0] == "items" {
		canon("item", 1)
	}
	if root == "item" && len(segs) >= 1 && segs[0] == "fields" {
		canon("field", 1)
	}
	if len(segs) == 0 {
		return ""
	}
	return root + ":" + joinSegs(segs)
}

func joinSegs(segs []string) string {
	var b strings.Builder
	for i, s := range segs {
		if s == "*" || s == "**" || plainSeg.MatchString(s) {
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s)
			continue
		}
		b.WriteString("[" + strconv.Quote(s) + "]")
	}
	return b.String()
}

// parseRead splits `<domain>:<path>` into the domain and segments.
func parseRead(s string) (string, []string, error) {
	dom, rest, ok := strings.Cut(s, ":")
	if !ok || dom == "" || rest == "" {
		return "", nil, fmt.Errorf("not <domain>:<path>: %q", s)
	}
	var segs []string
	for len(rest) > 0 {
		switch {
		case rest[0] == '.':
			rest = rest[1:]
		case rest[0] == '[':
			end := strings.Index(rest, "\"]")
			if end < 0 {
				return "", nil, fmt.Errorf("unterminated segment in %q", s)
			}
			q, err := strconv.Unquote(rest[1 : end+1])
			if err != nil {
				return "", nil, fmt.Errorf("bad segment in %q: %v", s, err)
			}
			segs = append(segs, q)
			rest = rest[end+2:]
		default:
			end := strings.IndexAny(rest, ".[")
			if end < 0 {
				end = len(rest)
			}
			segs = append(segs, rest[:end])
			rest = rest[end:]
		}
	}
	return dom, segs, nil
}

// matchSegs matches a read against a pattern: `**` matches zero or more
// segments, `?` any one segment, `{a,b}` one of the alternatives, anything
// else exactly (so a pattern `*` covers only a dynamic key).
func matchSegs(pat, got []string) bool {
	if len(pat) == 0 {
		return len(got) == 0
	}
	switch pat[0] {
	case "**":
		for i := 0; i <= len(got); i++ {
			if matchSegs(pat[1:], got[i:]) {
				return true
			}
		}
		return false
	case "?":
		return len(got) > 0 && matchSegs(pat[1:], got[1:])
	}
	if len(got) == 0 {
		return false
	}
	if p := pat[0]; len(p) > 2 && p[0] == '{' && p[len(p)-1] == '}' {
		for _, alt := range strings.Split(p[1:len(p)-1], ",") {
			if alt == got[0] && matchSegs(pat[1:], got[1:]) {
				return true
			}
		}
		return false
	}
	return pat[0] == got[0] && matchSegs(pat[1:], got[1:])
}

type pattern struct {
	text string
	dom  string
	segs []string
}

func (p pattern) match(read string) bool {
	dom, segs, err := parseRead(read)
	return err == nil && dom == p.dom && matchSegs(p.segs, segs)
}

var entryCell = regexp.MustCompile("^\\|\\s*`([^`]+)`")

// docEntries reads the first-column code entries of the table rows between
// <!-- <marker>:begin --> and <!-- <marker>:end --> in a document.
func docEntries(t *testing.T, file, marker string) []pattern {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	var out []pattern
	in := false
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		switch line {
		case "<!-- " + marker + ":begin -->":
			in = true
			continue
		case "<!-- " + marker + ":end -->":
			in = false
			continue
		}
		if !in {
			continue
		}
		m := entryCell.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		dom, segs, err := parseRead(m[1])
		if err != nil {
			t.Fatalf("%s:%d: %v", file, i+1, err)
		}
		out = append(out, pattern{text: m[1], dom: dom, segs: segs})
	}
	if len(out) == 0 {
		t.Fatalf("%s: no %s entries", file, marker)
	}
	return out
}

var dslKind = regexp.MustCompile(`resources\.([A-Z][A-Za-z0-9]*)`)

// extractReads runs the analysis and adds the inventory kinds the built-in
// scenario definitions read through `resources.<Kind>`.
func extractReads(t *testing.T) map[string]map[string]bool {
	t.Helper()
	a := loadAnalyzer(t, contractPackages)
	a.run()
	defs, err := Definitions()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range defs {
		for _, m := range dslKind.FindAllStringSubmatch(string(d.Bytes), -1) {
			r := "kind:" + m[1]
			if a.reads[r] == nil {
				a.reads[r] = map[string]bool{}
			}
			a.reads[r]["contract/definitions/"+d.Name] = true
		}
	}
	if out := os.Getenv("KUBESEEK_CONTRACT_DUMP"); out != "" {
		dump := map[string][]string{}
		for r, locs := range maximal(a.reads) {
			dump[r] = sortedKeys(locs)
		}
		b, _ := json.MarshalIndent(dump, "", "  ")
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return a.reads
}

// maximal drops the reads that only descend towards a deeper read of the
// same domain (reading a.b.c implies reading a and a.b): the contract lists
// the deepest paths.
func maximal(reads map[string]map[string]bool) map[string]map[string]bool {
	type parsed struct {
		dom  string
		segs []string
	}
	ps := map[string]parsed{}
	for r := range reads {
		d, s, err := parseRead(r)
		if err == nil {
			ps[r] = parsed{d, s}
		}
	}
	out := map[string]map[string]bool{}
	for r, p := range ps {
		inner := false
		for r2, q := range ps {
			if r2 != r && q.dom == p.dom && len(q.segs) > len(p.segs) && slicesEqual(q.segs[:len(p.segs)], p.segs) {
				inner = true
				break
			}
		}
		if !inner {
			out[r] = reads[r]
		}
	}
	return out
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func briefLocs(locs map[string]bool) string {
	l := sortedKeys(locs)
	if len(l) > 3 {
		l = append(l[:3], fmt.Sprintf("... %d more", len(l)-3))
	}
	return strings.Join(l, "; ")
}

// TestInputContract fails when the engine reads an input field that the
// contract in docs/input-contract.md does not list, or when the contract
// lists a field the engine does not read.
func TestInputContract(t *testing.T) {
	reads := extractReads(t)
	entries := docEntries(t, filepath.Join("..", "..", "docs", "input-contract.md"), "contract")

	// the extractor must see every input domain; an empty domain means the
	// analysis lost track of the sources, not that the engine stopped reading
	domains := map[string]int{}
	for r := range reads {
		d, _, _ := strings.Cut(r, ":")
		domains[d]++
	}
	for _, d := range []string{"snapshot", "supplement", "row", "properties", "item", "field", "kind", "probes"} {
		if domains[d] == 0 {
			t.Errorf("extractor found no %s reads (analysis broken?)", d)
		}
	}

	used := make([]bool, len(entries))
	var missing []string
	deep := maximal(reads)
	for _, r := range sortedKeys(deep) {
		covered := false
		for i, e := range entries {
			if e.match(r) {
				used[i] = true
				covered = true
			}
		}
		if !covered {
			missing = append(missing, fmt.Sprintf("  %s   <- %s", r, briefLocs(reads[r])))
		}
	}
	if len(missing) > 0 {
		t.Errorf("engine reads %d input field(s) outside docs/input-contract.md; add each to the contract (with its source) or stop reading it:\n%s",
			len(missing), strings.Join(missing, "\n"))
	}
	var stale []string
	for i, e := range entries {
		if !used[i] {
			stale = append(stale, "  "+e.text)
		}
	}
	if len(stale) > 0 {
		t.Errorf("docs/input-contract.md lists %d entr(ies) no engine code reads; remove them:\n%s", len(stale), strings.Join(stale, "\n"))
	}
}

// postureCheckPackages are the packages of the posture checks (scenario-engine
// check). They may read what the path code reads (the contract block) and
// the posture-only fields (the checks block); the path code may not read the
// posture-only fields (TestInputContract keeps them out of the contract
// block).
var postureCheckPackages = []string{"checks"}

// TestPostureInputContract fails when the posture checks read an input
// field neither block of docs/input-contract.md lists, or when the checks
// block lists a field the checks do not read.
func TestPostureInputContract(t *testing.T) {
	a := loadAnalyzer(t, postureCheckPackages)
	a.run()
	doc := filepath.Join("..", "..", "docs", "input-contract.md")
	shared := docEntries(t, doc, "contract")
	own := docEntries(t, doc, "checks")
	used := make([]bool, len(own))
	// every value the checks read is also tested for the collector's
	// markers; the marker reads are matched on their own so that they do
	// not hide the field reads below them
	plain := map[string]map[string]bool{}
	var missing []string
	for _, r := range sortedKeys(a.reads) {
		if !strings.HasSuffix(r, `["$kubeseek_unknown"]`) && !strings.HasSuffix(r, `["$kubeseek_partial"]`) {
			plain[r] = a.reads[r]
			continue
		}
		covered := false
		for i, e := range own {
			if e.match(r) {
				used[i], covered = true, true
			}
		}
		if !covered {
			missing = append(missing, fmt.Sprintf("  %s   <- %s", r, briefLocs(a.reads[r])))
		}
	}
	deep := maximal(plain)
	if out := os.Getenv("KUBESEEK_CONTRACT_DUMP"); out != "" {
		b, _ := json.MarshalIndent(deep, "", "  ")
		if err := os.WriteFile(out+".checks.json", b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"snapshot", "supplement", "properties"} {
		found := false
		for r := range deep {
			found = found || strings.HasPrefix(r, d+":")
		}
		if !found {
			t.Errorf("extractor found no %s reads in the checks (analysis broken?)", d)
		}
	}
	for _, r := range sortedKeys(deep) {
		covered := false
		for i, e := range own {
			if e.match(r) {
				used[i] = true
				covered = true
			}
		}
		for _, e := range shared {
			covered = covered || e.match(r)
		}
		if !covered {
			missing = append(missing, fmt.Sprintf("  %s   <- %s", r, briefLocs(a.reads[r])))
		}
	}
	if len(missing) > 0 {
		t.Errorf("the checks read %d input field(s) outside docs/input-contract.md (2.10 or the contract block):\n%s",
			len(missing), strings.Join(missing, "\n"))
	}
	for i, e := range own {
		if !used[i] {
			t.Errorf("docs/input-contract.md 2.10 lists %s, which the checks do not read", e.text)
		}
	}
}

// checkUnread fails when any read (not only the deepest ones) matches an
// entry of the marked block.
func checkUnread(t *testing.T, doc, marker, what string) {
	t.Helper()
	reads := extractReads(t)
	pats := docEntries(t, filepath.Join("..", "..", "docs", doc), marker)
	var bad []string
	for _, r := range sortedKeys(reads) {
		for _, m := range pats {
			if m.match(r) {
				bad = append(bad, fmt.Sprintf("  %s matches %s   <- %s", r, m.text, briefLocs(reads[r])))
			}
		}
	}
	if len(bad) > 0 {
		t.Errorf("engine reads %s (docs/%s):\n%s", what, doc, strings.Join(bad, "\n"))
	}
}

// TestMaskableDataUnread fails when the engine reads a field that
// docs/required-data.md declares maskable (a collector may redact it).
func TestMaskableDataUnread(t *testing.T) {
	checkUnread(t, "required-data.md", "maskable", "data a collector may mask")
}

// TestCollectorMarkersUnread fails when the engine reads a marker that only
// the collector's projection writes (docs/input-contract.md).
func TestCollectorMarkersUnread(t *testing.T) {
	checkUnread(t, "input-contract.md", "forbidden", "collector-specific projection markers")
}

// TestContractExtractor pins the extractor's behaviour on representative
// access shapes so that a silent analysis regression cannot empty the check.
func TestContractExtractor(t *testing.T) {
	for _, tc := range []struct {
		pat, read string
		want      bool
	}{
		{"properties:spec.containers", "properties:spec.containers", true},
		{"properties:spec.containers", "properties:spec.containers.env", false},
		{"properties:spec.**", "properties:spec.containers.env", true},
		{"properties:spec.*", "properties:spec.containers", false},
		{"properties:spec.*", "properties:spec.*", true},
		{"properties:?.env.value", "properties:x.env.value", true},
		{"properties:**.env.value", "properties:spec.containers.env.value", true},
		{"properties:spec.{containers,initContainers}.name", "properties:spec.initContainers.name", true},
		{"properties:spec.{containers,initContainers}.name", "properties:spec.volumes.name", false},
		{"properties:**.{$kubeseek_unknown,$kubeseek_partial}", `properties:spec.volumes["$kubeseek_unknown"]`, true},
		{`snapshot:datasets["host.files"].items`, `snapshot:datasets["host.files"].items`, true},
		{`field:["status.phase"].state`, `field:["status.phase"].state`, true},
	} {
		dom, segs, err := parseRead(tc.pat)
		if err != nil {
			t.Fatal(err)
		}
		if got := (pattern{dom: dom, segs: segs}).match(tc.read); got != tc.want {
			t.Errorf("%s ~ %s = %v, want %v", tc.pat, tc.read, got, tc.want)
		}
	}
	if s := joinSegs([]string{"metadata", "annotations", "kubernetes.io/service-account.name"}); s != `metadata.annotations["kubernetes.io/service-account.name"]` {
		t.Errorf("joinSegs = %s", s)
	}
}
