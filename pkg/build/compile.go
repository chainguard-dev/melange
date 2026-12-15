// Copyright 2023 Chainguard, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package build

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/chainguard-dev/clog"
	"mvdan.cc/sh/v3/syntax"

	"chainguard.dev/melange/pkg/cond"
	"chainguard.dev/melange/pkg/config"
	"chainguard.dev/melange/pkg/util"
)

const unidentifiablePipeline = "???"

// CompileOption adjusts what a Compile produces.
type CompileOption func(*Compiled)

// WithDependenciesOnly narrows compilation to what a caller resolving build
// dependencies needs, which is the `uses:` tree and the packages it pulls in.
//
// The compiled pipelines are not runnable: each step's `runs:` keeps the
// comments and formatting it was written with, because normalizing it is the
// single most expensive part of compiling and a caller that only reads
// .environment.contents.packages discards it. Everything else — substitution,
// validation, conditionals and the resolved dependency list — is unchanged, so
// a definition that fails to compile still fails the same way.
//
// Do not use this to produce a configuration that will be built or recorded:
// use a plain Compile for that.
func WithDependenciesOnly() CompileOption {
	return func(c *Compiled) {
		c.dependenciesOnly = true
	}
}

func (t *Test) Compile(ctx context.Context) error {
	cfg := t.Configuration

	// TODO: Make this parameter go away when we revisit subtitutions.
	flavor := "gnu"

	sm, err := NewSubstitutionMap(&cfg, t.Arch, flavor, nil)
	if err != nil {
		return err
	}

	// ignore does not force the embedded definitions: it only evaluates the
	// build pipelines, which a test never runs.
	ignore := &Compiled{
		PipelineDirs: t.PipelineDirs,
		PipelineFS:   t.PipelineFS,
	}
	kinds, err := normalizeStrictSources(t.StrictSourcesFromCache)
	if err != nil {
		return err
	}
	t.StrictSourcesFromCache = kinds
	opts := []CompileOption{withEmbeddedSources(kinds)}

	// We want to evaluate this but not accumulate its deps.
	if err := ignore.CompilePipelines(ctx, sm, cfg.Pipeline); err != nil {
		return fmt.Errorf("compiling package %q pipelines: %w", t.Package, err)
	}

	for i, sp := range cfg.Subpackages {
		sm := sm.Subpackage(&sp)
		if sp.If != "" {
			sp.If, err = util.MutateAndQuoteStringFromMap(sm.Substitutions, sp.If)
			if err != nil {
				return fmt.Errorf("mutating subpackage if: %w", err)
			}
		}

		// We want to evaluate this but not accumulate its deps.
		if err := ignore.CompilePipelines(ctx, sm, sp.Pipeline); err != nil {
			return fmt.Errorf("compiling subpackage %q: %w", sp.Name, err)
		}

		if sp.Test == nil {
			continue
		}

		test := newCompiled(t.PipelineDirs, t.PipelineFS, opts)

		te := &cfg.Subpackages[i].Test.Environment.Contents

		// Append the subpackage that we're testing to be installed.
		te.Packages = append(te.Packages, sp.Name)

		if err := test.CompilePipelines(ctx, sm, sp.Test.Pipeline); err != nil {
			return fmt.Errorf("compiling subpackage %q tests: %w", sp.Name, err)
		}

		// Append anything this subpackage test needs. Packages and capabilities
		// are scoped to this subpackage's test container, not shared across
		// every test in the configuration.
		te.Packages = append(te.Packages, test.Needs...)

		// Sort and remove duplicates.
		te.Packages = slices.Compact(slices.Sorted(slices.Values(te.Packages)))

		addCapabilities(&cfg.Subpackages[i].Test.Capabilities, test.Capabilities)
	}

	if cfg.Test != nil {
		test := newCompiled(t.PipelineDirs, t.PipelineFS, opts)

		te := &t.Configuration.Test.Environment.Contents

		// Append the main test package to be installed unless explicitly specified by the command line.
		if t.Package != "" {
			te.Packages = append(te.Packages, t.Package)
		} else {
			te.Packages = append(te.Packages, t.Configuration.Package.Name)
		}

		if err := test.CompilePipelines(ctx, sm, cfg.Test.Pipeline); err != nil {
			return fmt.Errorf("compiling %q test pipelines: %w", t.Package, err)
		}

		// Append anything the main package test needs.
		te.Packages = append(te.Packages, test.Needs...)

		// Sort and remove duplicates.
		te.Packages = slices.Compact(slices.Sorted(slices.Values(te.Packages)))

		addCapabilities(&t.Configuration.Test.Capabilities, test.Capabilities)
	}

	return nil
}

// Compile compiles all configuration, including tests, by loading any pipelines and substituting all variables.
func (b *Build) Compile(ctx context.Context, opts ...CompileOption) error {
	cfg := b.Configuration
	kinds, err := normalizeStrictSources(b.StrictSourcesFromCache)
	if err != nil {
		return err
	}
	b.StrictSourcesFromCache = kinds
	opts = append(opts, withEmbeddedSources(kinds))
	sm, err := NewSubstitutionMap(cfg, b.Arch, b.buildFlavor(), b.EnabledBuildOptions)
	if err != nil {
		return err
	}

	c := newCompiled(b.PipelineDirs, b.PipelineFS, opts)

	if err := c.CompilePipelines(ctx, sm, cfg.Pipeline); err != nil {
		return fmt.Errorf("compiling %q pipelines: %w", cfg.Package.Name, err)
	}

	if err := c.CompilePipelines(ctx, sm, cfg.Finalize); err != nil {
		return fmt.Errorf("compiling finalize %q: %w", cfg.Package.Name, err)
	}

	for i, sp := range cfg.Subpackages {
		sm := sm.Subpackage(&sp)

		if sp.If != "" {
			sp.If, err = util.MutateAndQuoteStringFromMap(sm.Substitutions, sp.If)
			if err != nil {
				return fmt.Errorf("mutating subpackage %q, if: %w", sp.Name, err)
			}
		}

		if err := c.CompilePipelines(ctx, sm, sp.Pipeline); err != nil {
			return fmt.Errorf("compiling subpackage %q: %w", sp.Name, err)
		}

		if sp.Test == nil {
			continue
		}

		tc := newCompiled(b.PipelineDirs, b.PipelineFS, opts)
		if err := tc.CompilePipelines(ctx, sm, sp.Test.Pipeline); err != nil {
			return fmt.Errorf("compiling subpackage %q tests: %w", sp.Name, err)
		}

		te := &cfg.Subpackages[i].Test.Environment.Contents

		// Append the subpackage that we're testing to be installed.
		te.Packages = append(te.Packages, sp.Name)

		// Append anything this subpackage test needs.
		te.Packages = append(te.Packages, tc.Needs...)

		// Sort and remove duplicates.
		te.Packages = slices.Compact(slices.Sorted(slices.Values(te.Packages)))

		// Capabilities gathered from the test pipelines are recorded on the test
		// rather than on b.Configuration.Capabilities: `melange build` never runs
		// the test pipelines, so granting them to the build runner would only
		// over-privilege it. Recording them here keeps the requirement in the
		// compiled configuration, so `melange test` on a compiled manifest (or on
		// the .melange.yaml embedded in the APK) still gets them, mirroring how
		// needs.packages is folded into test.environment.
		addCapabilities(&cfg.Subpackages[i].Test.Capabilities, tc.Capabilities)
	}

	ic := &b.Configuration.Environment.Contents
	ic.Packages = append(ic.Packages, c.Needs...)

	// Capabilities needed by the build pipelines apply to the build runner.
	addCapabilities(&b.Configuration.Capabilities, c.Capabilities)
	warnCapabilityConflicts(ctx, b.Configuration.Capabilities)

	if cfg.Test != nil {
		tc := newCompiled(b.PipelineDirs, b.PipelineFS, opts)

		if err := tc.CompilePipelines(ctx, sm, cfg.Test.Pipeline); err != nil {
			return fmt.Errorf("compiling %q test pipelines: %w", cfg.Package.Name, err)
		}

		te := &b.Configuration.Test.Environment.Contents
		te.Packages = append(te.Packages, tc.Needs...)

		// This can be overridden by the command line but in the context of a build, just use the main package.
		te.Packages = append(te.Packages, b.Configuration.Package.Name)

		// Sort and remove duplicates.
		te.Packages = slices.Compact(slices.Sorted(slices.Values(te.Packages)))

		// As above: scoped to the test's runner, not the build runner, but kept in
		// the compiled configuration so it survives a compile/test round trip.
		addCapabilities(&b.Configuration.Test.Capabilities, tc.Capabilities)
	}

	return nil
}

type Compiled struct {
	PipelineDirs []string
	// PipelineFS, when set, is where PipelineDirs are resolved instead of the
	// host file system.
	PipelineFS fs.FS
	Needs      []string
	// Capabilities are the Linux capabilities the compiled pipelines request be
	// added to their runner. Pipelines can only add capabilities, so this is a
	// plain add-list rather than an add/drop pair.
	Capabilities []string

	// dependenciesOnly skips producing runnable `runs:` bodies. See
	// WithDependenciesOnly.
	dependenciesOnly bool

	// embeddedSources lists the source step kinds that take their definitions
	// from the ones built into melange.
	embeddedSources []string
}

func newCompiled(pipelineDirs []string, pipelineFS fs.FS, opts []CompileOption) *Compiled {
	c := &Compiled{PipelineDirs: pipelineDirs, PipelineFS: pipelineFS}
	for _, opt := range opts {
		opt(c)
	}

	return c
}

func (c *Compiled) CompilePipelines(ctx context.Context, sm *SubstitutionMap, pipelines []config.Pipeline) error {
	for i := range pipelines {
		if err := c.compilePipeline(ctx, sm, &pipelines[i], nil); err != nil {
			return fmt.Errorf("compiling Pipeline[%d]: %w", i, err)
		}

		if err := c.gatherDeps(ctx, &pipelines[i]); err != nil {
			return fmt.Errorf("gathering deps for Pipeline[%d]: %w", i, err)
		}
	}

	return nil
}

func (c *Compiled) compilePipeline(ctx context.Context, sm *SubstitutionMap, pipeline *config.Pipeline, parent map[string]string) error {
	name, uses, with := pipeline.Name, pipeline.Uses, maps.Clone(pipeline.With)

	// When compiling an already-compiled config, `uses` will be redundant and FYI only,
	// so ignore it if there is also a `pipelines` spelled out.
	//
	// A source step's script is what keeps it off the network, so a compiled
	// configuration's inline copy, like a pipeline directory's, is not trusted.
	embedded := strictStep(c.embeddedSources, uses)
	if uses != "" && (len(pipeline.Pipeline) == 0 || embedded != "") {
		// Validate that 'uses' does not contain path traversal sequences or absolute paths.
		if filepath.IsAbs(uses) || strings.Contains(uses, "..") {
			return fmt.Errorf("invalid pipeline 'uses' value %q: must not contain absolute paths or '..' sequences", uses)
		}
		// Any other spelling of the name would reach a file of a pipeline
		// directory on a case-insensitive file system, and the recorded
		// configuration would differ from a build without the flag.
		if embedded != "" && uses != embedded {
			return fmt.Errorf("with --strict-sources-from-cache, pipeline 'uses' value %q does not name %s exactly; spell it %s", uses, embedded, embedded)
		}

		arrivedCompiled := len(pipeline.Pipeline) > 0
		arrivedNeeds := pipeline.Needs
		if embedded != "" {
			// Only a step melange compiled is replaced; anything else with
			// children of its own would lose them without a word.
			if arrivedCompiled && !compiledShape(pipeline) {
				return fmt.Errorf("pipeline %q has a pipeline of its own that is not the compiled shape of that step (one `runs:` step); with --strict-sources-from-cache its definition comes from melange, so remove it", embedded)
			}
			pipeline.Runs, pipeline.Pipeline, pipeline.Inputs, pipeline.Needs = "", nil, nil, nil
		}
		doc, err := c.document(ctx, uses, embedded != "")
		if err != nil {
			return err
		}
		if doc != nil {
			if err := doc.Decode(pipeline); err != nil {
				return fmt.Errorf("unable to parse pipeline %q: %w", uses, err)
			}
		}

		for k := range with {
			if _, ok := pipeline.Inputs[k]; !ok {
				if embedded != "" && arrivedCompiled {
					return fmt.Errorf("undefined input %q to pipeline %q: the step was compiled by a melange whose %s inputs differ from this one's", k, pipeline.Uses, embedded)
				}
				return fmt.Errorf("undefined input %q to pipeline %q", k, pipeline.Uses)
			}
		}

		// We want to keep the original name here because loading the pipeline will overwrite it.
		pipeline.Name = name

		// A step that arrived compiled keeps the packages its compiled
		// configuration recorded for it, as it does without the flag.
		if embedded != "" && arrivedCompiled {
			pipeline.Needs = arrivedNeeds
		}
	}

	if parent != nil {
		m := maps.Clone(parent)
		maps.Copy(m, with)
		with = m
	}

	validated, err := validateWith(with, pipeline.Inputs)
	if err != nil {
		return fmt.Errorf("unable to validate with: %w", err)
	}

	mutated, err := sm.MutateWith(validated)
	if err != nil {
		return fmt.Errorf("mutating with: %w", err)
	}

	// allow input mutations on needs.packages
	if pipeline.Needs != nil {
		for i := range pipeline.Needs.Packages {
			pipeline.Needs.Packages[i], err = util.MutateStringFromMap(mutated, pipeline.Needs.Packages[i])
			if err != nil {
				return fmt.Errorf("mutating needs: %w", err)
			}
		}
	}

	if pipeline.WorkDir != "" {
		pipeline.WorkDir, err = util.MutateStringFromMap(mutated, pipeline.WorkDir)
		if err != nil {
			return fmt.Errorf("mutating workdir: %w", err)
		}
	}

	pipeline.Runs, err = util.MutateStringFromMap(mutated, pipeline.Runs)
	if err != nil {
		return fmt.Errorf("mutating runs: %w", err)
	}

	// Drop any comments to avoid leaking things into .melange.json. Parsing
	// the script to do it costs more than the rest of compiling the step, so
	// a caller that is only resolving dependencies skips it.
	if !c.dependenciesOnly {
		pipeline.Runs, err = stripComments(pipeline.Runs)
		if err != nil {
			return fmt.Errorf("stripping runs comments: %w", err)
		}
	}

	if pipeline.If != "" {
		pipeline.If, err = util.MutateAndQuoteStringFromMap(mutated, pipeline.If)
		if err != nil {
			return fmt.Errorf("mutating if: %w", err)
		}
	}

	for i := range pipeline.Pipeline {
		p := &pipeline.Pipeline[i]

		// Inherit workdir from parent pipeline unless overridden.
		if p.WorkDir == "" {
			p.WorkDir = pipeline.WorkDir
		}

		if err := c.compilePipeline(ctx, sm, p, mutated); err != nil {
			return fmt.Errorf("compiling Pipeline[%d]: %w", i, err)
		}
	}

	// We only want to include "with"s that have non-default values.
	defaults := map[string]string{}
	for k, v := range pipeline.Inputs {
		defaults[k] = v.Default
	}
	cleaned := map[string]string{}
	for k := range with {
		nk := fmt.Sprintf("${{inputs.%s}}", k)

		nv := mutated[nk]
		if nv != defaults[k] {
			cleaned[k] = nv
		}
	}
	pipeline.With = cleaned

	// We don't care about the documented inputs.
	pipeline.Inputs = nil

	return nil
}

// addCapabilities folds the capabilities gathered from pipelines (adds) into
// the Add set of the runner's capabilities configuration (dst), sorting and
// deduplicating the result. It leaves dst untouched when there is nothing to
// add.
func addCapabilities(dst *config.Capabilities, adds []string) {
	if len(adds) == 0 {
		return
	}
	dst.Add = slices.Compact(slices.Sorted(slices.Values(append(dst.Add, adds...))))
}

// warnCapabilityConflicts warns when a capability ends up in both the Add and
// Drop sets, which the runners resolve inconsistently (under bubblewrap the
// drop silently wins on flag order; docker/qemu decide downstream).
func warnCapabilityConflicts(ctx context.Context, caps config.Capabilities) {
	var conflicts []string
	for _, c := range caps.Add {
		if slices.Contains(caps.Drop, c) {
			conflicts = append(conflicts, c)
		}
	}
	if len(conflicts) > 0 {
		clog.FromContext(ctx).Warnf("capabilities %v are both added and dropped; the runner decides which wins", conflicts)
	}
}

// readUses reads the definition named by uses from the configured pipeline
// directories, falling back to the ones built into melange.
func (c *Compiled) readUses(ctx context.Context, uses string) ([]byte, error) {
	log := clog.FromContext(ctx)

	var data []byte
	// Set this to fail up front in case there are no pipeline dirs specified
	// and we can't find them.
	err := fmt.Errorf("could not find 'uses' pipeline %q", uses)

	for _, pd := range c.PipelineDirs {
		log.Debugf("trying to load pipeline %q from %q", uses, pd)
		if c.PipelineFS != nil {
			// Cleaned on its own, uses still starts with ".." or "/" if it
			// would leave pd once joined to it. Cleaning also accepts the
			// spellings the host file system does, such as "./fetch".
			name := path.Clean(uses + ".yaml")
			if !fs.ValidPath(name) {
				return nil, fmt.Errorf("pipeline 'uses' value %q resolves outside pipeline directory %q", uses, pd)
			}
			dir := path.Clean(pd)
			if !fs.ValidPath(dir) {
				continue
			}
			data, err = fs.ReadFile(c.PipelineFS, path.Join(dir, name))
			if err == nil {
				break
			}
			continue
		}
		target := filepath.Join(pd, uses+".yaml")
		// Verify the resolved path is still within the pipeline directory.
		if rel, err := filepath.Rel(pd, filepath.Clean(target)); err != nil || strings.HasPrefix(rel, "..") {
			return nil, fmt.Errorf("pipeline 'uses' value %q resolves outside pipeline directory %q", uses, pd)
		}
		data, err = os.ReadFile(target) // #nosec G304 - Loading pipeline definition from configured directory
		if err == nil {
			log.Debugf("Found pipeline %s", string(data))
			break
		}
	}
	if err != nil {
		log.Debugf("trying to load pipeline %q from embedded fs pipelines/%q.yaml", uses, uses)
		data, err = PipelinesFS.ReadFile("pipelines/" + uses + ".yaml")
		if err != nil {
			return nil, fmt.Errorf("unable to load pipeline: %w", err)
		}
	}

	return data, nil
}

func identity(p *config.Pipeline) string {
	if p.Name != "" {
		return p.Name
	}
	if p.Uses != "" {
		return p.Uses
	}

	return unidentifiablePipeline
}

func (c *Compiled) gatherDeps(ctx context.Context, pipeline *config.Pipeline) error {
	log := clog.FromContext(ctx)

	id := identity(pipeline)

	if pipeline.If != "" {
		if result, err := cond.Evaluate(pipeline.If); err != nil {
			return fmt.Errorf("evaluating conditional %q: %w", pipeline.If, err)
		} else if !result {
			return nil
		}
	}

	if pipeline.Needs != nil {
		for _, pkg := range pipeline.Needs.Packages {
			log.Debugf("  adding package %q for pipeline %q", pkg, id)
		}
		c.Needs = append(c.Needs, pipeline.Needs.Packages...)

		// Widening the sandbox is more consequential than adding a package, so
		// surface it at Info (not Debug like packages above).
		if adds := pipeline.Needs.Capabilities.Add; len(adds) > 0 {
			if err := pipeline.Needs.Capabilities.Validate(); err != nil {
				return fmt.Errorf("pipeline %q: %w", id, err)
			}
			log.Infof("pipeline %q adds capabilities %v to the runner", id, adds)
			c.Capabilities = append(c.Capabilities, adds...)
		}

		pipeline.Needs = nil
	}

	for _, p := range pipeline.Pipeline {
		if err := c.gatherDeps(ctx, &p); err != nil {
			return err
		}
	}

	return nil
}

func maybeIncludeSyntaxError(runs string, err error) error {
	var perr syntax.ParseError
	if !errors.As(err, &perr) {
		return err
	}

	line := perr.Pos.Line()
	lines := strings.Split(runs, "\n")
	if line <= 0 || line > uint(len(lines)) {
		return err
	}

	// perr.Pos.Col() returns uint, convert to int for padding calculation
	// Column numbers are small in practice, so this conversion is safe
	padding := len("> ") + int(perr.Pos.Col()) // #nosec G115 - column numbers are always small

	// For example...
	// 14:13: not a valid test operator: -m
	// > if [[ uname -m == 'x86_64']]; then
	//               ^
	return fmt.Errorf("%w:\n> %s\n%*s", err, lines[line-1], padding, "^")
}

func stripComments(runs string) (string, error) {
	parser := syntax.NewParser(syntax.KeepComments(false))
	printer := syntax.NewPrinter()

	builder := strings.Builder{}

	// The KeepComments(false) option drops comments, including the shebang.
	// We don't want to do that, so keep the first line if it starts with #!
	if idx := strings.IndexRune(runs, '\n'); idx != -1 {
		firstLine := runs[0 : idx+1]
		if strings.HasPrefix(firstLine, "#!") {
			builder.WriteString(firstLine)
		}
	}

	for stmt, err := range parser.StmtsSeq(strings.NewReader(runs)) {
		if err != nil {
			return "", maybeIncludeSyntaxError(runs, err)
		}
		perr := printer.Print(&builder, stmt)
		if perr != nil {
			return "", maybeIncludeSyntaxError(runs, perr)
		}
		builder.WriteRune('\n')
	}

	return builder.String(), nil
}
