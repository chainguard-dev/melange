// Copyright 2022 Chainguard, Inc.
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

package bump

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/chainguard-dev/clog"
	"github.com/dprotaso/go-yit"
	"gopkg.in/yaml.v3"

	"chainguard.dev/melange/pkg/config"
	"chainguard.dev/melange/pkg/renovate"
	"chainguard.dev/melange/pkg/util"
)

// varsRefRe matches ${{vars.some-name}} references in template strings.
var varsRefRe = regexp.MustCompile(`\$\{\{vars\.([^}]+)\}\}`)

// commitRe matches a full SHA-1 or SHA-256 git object name.
var commitRe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// BumpConfig contains the configuration data for a bump
// renovator.
type BumpConfig struct {
	TargetVersion  string
	ExpectedCommit string
	CommitResolver CommitResolver
}

// CheckoutSource is the source of a "git-checkout" pipeline step after
// variable substitution for the target version. At most one of Tag and Branch
// is set.
type CheckoutSource struct {
	Repository string
	Tag        string
	Branch     string
}

// CommitResolver returns the commit that a checkout's tag or branch names in
// its repository: for an annotated tag, the commit the tag points to, not the
// tag object. It returns an error when it cannot tell, such as when the tag
// does not exist.
type CommitResolver func(ctx context.Context, source CheckoutSource) (string, error)

// Option sets a config option on a BumpConfig.
type Option func(cfg *BumpConfig) error

// WithTargetVersion sets the desired target version for the
// bump renovator.
func WithTargetVersion(targetVersion string) Option {
	return func(cfg *BumpConfig) error {
		cfg.TargetVersion = strings.TrimSpace(targetVersion)
		return nil
	}
}

// WithExpectedCommit sets the desired target expected commit for the
// bump renovator.
func WithExpectedCommit(expectedCommit string) Option {
	return func(cfg *BumpConfig) error {
		cfg.ExpectedCommit = expectedCommit
		return nil
	}
}

// WithCommitResolver gives each git-checkout of another source its own commit.
//
// Without a resolver, bump writes the expected commit (WithExpectedCommit)
// into every git-checkout it updates, including those that fetch a different
// repository, tag or branch, whose commit it cannot be.
//
// Pass a resolver only if the expected commit is the commit of the source of
// the first top-level git-checkout step in the main pipeline, with variables
// substituted for the target version, as package-updater looks it up. bump
// writes the expected commit into the checkouts of that source. For each
// other checkout it updates, whose tag or branch depends on package.version,
// bump writes the commit the resolver returns, even when the version is
// unchanged. It leaves the pin of any other checkout unchanged: one on a
// fixed tag or branch, or with no tag or branch. A resolver error, or a value
// that is not a full commit hash, fails the bump. Without an expected commit,
// bump updates no pins and does not call the resolver.
//
// Where bump cannot tell a checkout's source, it writes the expected commit
// as it does without a resolver: for every checkout when the main pipeline
// has no top-level git-checkout step or the first one's source cannot be
// evaluated, and for a checkout whose own source cannot be evaluated, such as
// one that uses a variable only defined at build time.
func WithCommitResolver(resolver CommitResolver) Option {
	return func(cfg *BumpConfig) error {
		cfg.CommitResolver = resolver
		return nil
	}
}

// New returns a renovator which performs a version bump.
func New(ctx context.Context, opts ...Option) renovate.Renovator {
	log := clog.FromContext(ctx)
	bcfg := BumpConfig{}

	for _, opt := range opts {
		if err := opt(&bcfg); err != nil {
			return func(context.Context, *renovate.RenovationContext) error {
				return fmt.Errorf("while constructing: %w", err)
			}
		}
	}

	return func(ctx context.Context, rc *renovate.RenovationContext) error {
		log.Infof("attempting to bump version to %s", bcfg.TargetVersion)

		packageNode, err := renovate.NodeFromMapping(rc.Configuration.Root().Content[0], "package")
		if err != nil {
			return err
		}

		versionNode, err := renovate.NodeFromMapping(packageNode, "version")
		if err != nil {
			return err
		}

		// if the version is changing then reset the epoch to 0 else if the version is the same then increment the epoch by 1
		epochNode, err := renovate.NodeFromMapping(packageNode, "epoch")
		if err != nil {
			return err
		}

		if versionNode.Value != bcfg.TargetVersion {
			epochNode.Value = "0"
		} else {
			epoch, err := strconv.Atoi(epochNode.Value)
			if err != nil {
				return err
			}
			epochNode.Value = fmt.Sprintf("%d", epoch+1)
		}

		versionNode.Value = bcfg.TargetVersion
		versionNode.Style = yaml.DoubleQuotedStyle
		versionNode.Tag = "!!str"

		rc.Vars[config.SubstitutionPackageVersion] = bcfg.TargetVersion
		rc.Vars[config.SubstitutionPackageEpoch] = epochNode.Value

		// Recompute variable transforms
		err = rc.Configuration.PerformVarSubstitutions(rc.Vars)
		if err != nil {
			return err
		}

		// Find the YAML nodes of the main build stages: the main pipeline and
		// the finalize pipelines, which run as part of the same build.
		stageNodes, err := mainStageNodes(rc.Configuration.Root().Content[0])
		if err != nil {
			return err
		}
		if len(stageNodes) == 0 {
			// The main pipeline doesn't exist. This is valid for empty virtual and metapackages so
			// we will just return early instead of throwing an error
			log.Infof("no main pipeline found, will not update expected commits or checksums")
			return nil
		}

		// Look for fetch nodes.
		for _, stageNode := range stageNodes {
			it := yit.FromNode(stageNode).
				RecurseNodes().
				Filter(yit.WithMapValue("fetch"))

			for fetchNode, ok := it(); ok; fetchNode, ok = it() {
				if err := updateFetch(ctx, rc, fetchNode, bcfg.TargetVersion); err != nil {
					return err
				}
			}
		}

		// Look for git-checkout nodes.
		var gitCheckoutNodes []*yaml.Node
		for _, stageNode := range stageNodes {
			it := yit.FromNode(stageNode).
				RecurseNodes().
				Filter(yit.WithMapValue("git-checkout"))
			for gitCheckoutNode, ok := it(); ok; gitCheckoutNode, ok = it() {
				gitCheckoutNodes = append(gitCheckoutNodes, gitCheckoutNode)
			}
		}

		// With a resolver, find the source the expected commit belongs to, so
		// that checkouts of other sources can get their own commits.
		var commits *commitPlan
		if bcfg.CommitResolver != nil && bcfg.ExpectedCommit != "" {
			commits, err = newCommitPlan(ctx, rc, bcfg)
			if err != nil {
				return err
			}
		}

		// bumped maps the source of each checkout the loop below updates, as
		// written before the bump, to the commit it was given.
		bumped := make(map[gitCheckoutSource]string, len(gitCheckoutNodes))
		for _, gitCheckoutNode := range gitCheckoutNodes {
			// When there are multiple git-checkout nodes, only bump the ones
			// whose tag is derived from package.version. With a single
			// git-checkout node, always bump it regardless of its tag.
			if versioned, err := gitCheckoutDependsOnVersion(rc.Configuration, gitCheckoutNode); err != nil {
				return err
			} else if len(gitCheckoutNodes) > 1 && !versioned {
				log.Infof("Skipping git-checkout node as tag is not derived from package.version")
				continue
			}

			commit := bcfg.ExpectedCommit
			if commits != nil {
				var keep bool
				commit, keep, err = commits.commitFor(ctx, gitCheckoutNode)
				if err != nil {
					return err
				}
				if keep {
					continue
				}
			}

			if source, ok := readGitCheckoutSource(gitCheckoutNode); ok {
				bumped[source] = commit
			}
			if err := updateGitCheckout(ctx, gitCheckoutNode, commit); err != nil {
				return err
			}
		}

		// A git-checkout outside the main pipeline that fetches the same
		// repository, ref and commit as one bumped above is the same source
		// fetched again, so it has to move with it. Any other checkout there
		// fetches a different source whose commit bump does not know.
		for _, gitCheckoutNode := range secondaryGitCheckouts(rc.Configuration.Root().Content[0]) {
			source, ok := readGitCheckoutSource(gitCheckoutNode)
			if !ok {
				continue
			}
			commit, ok := bumped[source]
			if !ok {
				continue
			}
			if err := updateGitCheckout(ctx, gitCheckoutNode, commit); err != nil {
				return err
			}
		}
		return nil
	}
}

// commitPlan decides which commit each main-pipeline git-checkout gets when
// bump has a commit resolver. See WithCommitResolver.
type commitPlan struct {
	rc       *renovate.RenovationContext
	expected string
	resolver CommitResolver
	// primary is the source of the first git-checkout step in the main
	// pipeline, the one the expected commit belongs to. ok is false when
	// the main pipeline has no top-level git-checkout step.
	primary CheckoutSource
	ok      bool
	// resolved caches the resolver's answer for each source.
	resolved map[CheckoutSource]string
}

func newCommitPlan(ctx context.Context, rc *renovate.RenovationContext, bcfg BumpConfig) (*commitPlan, error) {
	p := &commitPlan{
		rc:       rc,
		expected: bcfg.ExpectedCommit,
		resolver: bcfg.CommitResolver,
		resolved: map[CheckoutSource]string{},
	}

	// Callers look the expected commit up from the first top-level
	// git-checkout step of the main pipeline, so that step's source is
	// the one it belongs to.
	pipeline, err := renovate.NodeFromMapping(rc.Configuration.Root().Content[0], "pipeline")
	if err != nil {
		if strings.Contains(err.Error(), "not found in mapping") {
			return p, nil
		}
		return nil, err
	}
	for _, step := range pipeline.Content {
		uses, err := renovate.NodeFromMapping(step, "uses")
		if err != nil || uses.Value != "git-checkout" {
			continue
		}
		p.primary, err = evaluateCheckoutSource(rc.Vars, step)
		if err != nil {
			// Such as a variable that is only defined at build time.
			clog.FromContext(ctx).Warnf("not resolving commits per checkout: %v", err)
			return p, nil
		}
		p.ok = true
		break
	}
	return p, nil
}

// commitFor returns the commit for a git-checkout node that bump updates, or
// keep=true if bump should leave the node's pin as it is.
func (p *commitPlan) commitFor(ctx context.Context, node *yaml.Node) (commit string, keep bool, err error) {
	log := clog.FromContext(ctx)

	// Without a first checkout to compare against, there is no telling which
	// checkouts the expected commit belongs to: keep the behavior bump has
	// without a resolver.
	if !p.ok {
		return p.expected, false, nil
	}

	source, err := evaluateCheckoutSource(p.rc.Vars, node)
	if err != nil {
		// Such as a variable that is only defined at build time. Keep the
		// behavior bump has without a resolver.
		log.Warnf("not resolving the commit of this checkout: %v", err)
		return p.expected, false, nil
	}
	if source == p.primary {
		return p.expected, false, nil
	}

	// A checkout of another source. Leave alone a pin bump would not
	// rewrite anyway, so as not to look up a commit that is not used.
	withNode, err := renovate.NodeFromMapping(node, "with")
	if err != nil {
		return "", false, err
	}
	pin, err := renovate.NodeFromMapping(withNode, "expected-commit")
	if err != nil || strings.Contains(pin.Value, "${{") {
		return "", true, nil
	}

	// Only a tag or branch that moves with package.version names a new
	// commit. A fixed tag or branch keeps the commit it was pinned to.
	ref := ""
	if tag, err := renovate.NodeFromMapping(withNode, "tag"); err == nil {
		ref = tag.Value
	} else if branch, err := renovate.NodeFromMapping(withNode, "branch"); err == nil {
		ref = branch.Value
	}
	if ref == "" || !dependsOnVersion(ref, p.rc.Configuration) {
		log.Infof("keeping expected-commit of %s: its ref does not depend on package.version", source.Repository)
		return "", true, nil
	}

	if commit, ok := p.resolved[source]; ok {
		return commit, false, nil
	}
	commit, err = p.resolver(ctx, source)
	if err != nil {
		return "", false, fmt.Errorf("resolving commit for %s (tag %q, branch %q): %w", source.Repository, source.Tag, source.Branch, err)
	}
	if !commitRe.MatchString(commit) {
		return "", false, fmt.Errorf("resolving commit for %s (tag %q, branch %q): %q is not a full commit hash", source.Repository, source.Tag, source.Branch, commit)
	}
	log.Infof("resolved %s (tag %q, branch %q) to commit %s", source.Repository, source.Tag, source.Branch, commit)
	p.resolved[source] = commit
	return commit, false, nil
}

// evaluateCheckoutSource reads the repository, tag and branch of a
// "git-checkout" pipeline node and substitutes variables in them.
func evaluateCheckoutSource(vars map[string]string, node *yaml.Node) (CheckoutSource, error) {
	withNode, err := renovate.NodeFromMapping(node, "with")
	if err != nil {
		return CheckoutSource{}, err
	}
	value := func(key string) (string, error) {
		n, err := renovate.NodeFromMapping(withNode, key)
		if err != nil {
			return "", nil
		}
		v, err := util.MutateStringFromMap(vars, n.Value)
		if err != nil {
			return "", fmt.Errorf("evaluating git-checkout %s %q: %w", key, n.Value, err)
		}
		return v, nil
	}
	var source CheckoutSource
	if source.Repository, err = value("repository"); err != nil {
		return CheckoutSource{}, err
	}
	if source.Tag, err = value("tag"); err != nil {
		return CheckoutSource{}, err
	}
	if source.Branch, err = value("branch"); err != nil {
		return CheckoutSource{}, err
	}
	return source, nil
}

// mainStageNodes returns the YAML nodes of the stages that make up the main
// build, in the order they run: pipeline, then finalize. A stage the
// configuration does not have is left out, so a package with neither returns
// no nodes. Anything that walks pipeline steps for sources MUST walk all of
// them.
func mainStageNodes(root *yaml.Node) ([]*yaml.Node, error) {
	var nodes []*yaml.Node
	for _, key := range []string{"pipeline", "finalize"} {
		node, err := renovate.NodeFromMapping(root, key)
		if err != nil {
			if strings.Contains(err.Error(), "not found in mapping") {
				continue
			}
			return nil, err
		}
		nodes = append(nodes, node)
	}
	return nodes, nil
}

// gitCheckoutSource identifies what a "git-checkout" pipeline node fetches.
type gitCheckoutSource struct {
	repository string
	tag        string
	branch     string
	commit     string
}

// readGitCheckoutSource reads the source of a "git-checkout" pipeline node. It
// reports false when the node has no "with" mapping.
func readGitCheckoutSource(node *yaml.Node) (gitCheckoutSource, bool) {
	withNode, err := renovate.NodeFromMapping(node, "with")
	if err != nil {
		return gitCheckoutSource{}, false
	}
	value := func(key string) string {
		if n, err := renovate.NodeFromMapping(withNode, key); err == nil {
			return n.Value
		}
		return ""
	}
	return gitCheckoutSource{
		repository: value("repository"),
		tag:        value("tag"),
		branch:     value("branch"),
		commit:     value("expected-commit"),
	}, true
}

// secondaryGitCheckouts returns the "git-checkout" nodes in test.pipeline,
// subpackages[].pipeline and subpackages[].test.pipeline.
func secondaryGitCheckouts(root *yaml.Node) []*yaml.Node {
	var pipelines []*yaml.Node
	if pipeline, ok := testPipeline(root); ok {
		pipelines = append(pipelines, pipeline)
	}
	if subpackages, err := renovate.NodeFromMapping(root, "subpackages"); err == nil {
		for _, subpackage := range subpackages.Content {
			if pipeline, err := renovate.NodeFromMapping(subpackage, "pipeline"); err == nil {
				pipelines = append(pipelines, pipeline)
			}
			if pipeline, ok := testPipeline(subpackage); ok {
				pipelines = append(pipelines, pipeline)
			}
		}
	}

	var nodes []*yaml.Node
	for _, pipeline := range pipelines {
		it := yit.FromNode(pipeline).
			RecurseNodes().
			Filter(yit.WithMapValue("git-checkout"))
		for node, ok := it(); ok; node, ok = it() {
			nodes = append(nodes, node)
		}
	}
	return nodes
}

// testPipeline returns the pipeline of the "test" section of a package or
// subpackage node.
func testPipeline(node *yaml.Node) (*yaml.Node, bool) {
	test, err := renovate.NodeFromMapping(node, "test")
	if err != nil {
		return nil, false
	}
	pipeline, err := renovate.NodeFromMapping(test, "pipeline")
	if err != nil {
		return nil, false
	}
	return pipeline, true
}

// updateFetch takes a "fetch" pipeline node and updates the parameters of it.
func updateFetch(ctx context.Context, rc *renovate.RenovationContext, node *yaml.Node, _ string) error {
	log := clog.FromContext(ctx)
	withNode, err := renovate.NodeFromMapping(node, "with")
	if err != nil {
		return err
	}

	uriNode, err := renovate.NodeFromMapping(withNode, "uri")
	if err != nil {
		return err
	}

	log.Infof("processing fetch node:")

	// Fetch the new sources.
	evaluatedURI, err := util.MutateStringFromMap(rc.Vars, uriNode.Value)
	if err != nil {
		return err
	}
	log.Infof("  uri: %s", uriNode.Value)
	log.Infof("  evaluated: %s", evaluatedURI)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, evaluatedURI, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to fetch %s: %s", evaluatedURI, resp.Status)
	}
	defer resp.Body.Close()

	sha256 := sha256.New()
	sha512 := sha512.New()
	mw := io.MultiWriter(sha256, sha512)
	if _, err := io.Copy(mw, resp.Body); err != nil {
		return err
	}
	fileSHA256 := hex.EncodeToString(sha256.Sum(nil))
	log.Infof("  expected-sha256: %s", fileSHA256)

	fileSHA512 := hex.EncodeToString(sha512.Sum(nil))
	log.Infof("  expected-sha512: %s", fileSHA512)

	// Update expected hash nodes.
	nodeSHA256, err := renovate.NodeFromMapping(withNode, "expected-sha256")
	if err == nil {
		nodeSHA256.Value = fileSHA256
	}

	nodeSHA512, err := renovate.NodeFromMapping(withNode, "expected-sha512")
	if err == nil {
		nodeSHA512.Value = fileSHA512
	}

	return nil
}

// gitCheckoutDependsOnVersion reports whether a "git-checkout" pipeline node's
// tag is derived from package.version. If there is no tag (e.g. a branch-only
// checkout), it returns true since branches are often built from main and
// should not be skipped.
func gitCheckoutDependsOnVersion(cfg *config.Configuration, node *yaml.Node) (bool, error) {
	withNode, err := renovate.NodeFromMapping(node, "with")
	if err != nil {
		return false, err
	}

	// If a tag is present, check whether it contains a version substitution.
	tag, tagErr := renovate.NodeFromMapping(withNode, "tag")
	if tagErr == nil {
		return dependsOnVersion(tag.Value, cfg), nil
	}

	return true, nil
}

// updateGitCheckout takes a "git-checkout" pipeline node and updates the parameters of it.
func updateGitCheckout(ctx context.Context, node *yaml.Node, expectedGitSha string) error {
	log := clog.FromContext(ctx)

	withNode, err := renovate.NodeFromMapping(node, "with")
	if err != nil {
		return err
	}

	log.Infof("processing git-checkout node")

	if expectedGitSha != "" {
		// Update expected hash nodes.
		nodeCommit, err := renovate.NodeFromMapping(withNode, "expected-commit")
		if err == nil && !strings.Contains(nodeCommit.Value, "${{") {
			nodeCommit.Value = expectedGitSha
			log.Infof("  expected-commit: %s", expectedGitSha)
		}
	}

	return nil
}

// dependsOnVersion checks whether a template value is derived from
// ${{package.version}}, either directly or through vars/var-transforms
// that reference package.version.
func dependsOnVersion(value string, cfg *config.Configuration) bool {
	if strings.Contains(value, "${{package.version}}") {
		return true
	}

	// Extract all ${{vars.X}} references from the value.
	matches := varsRefRe.FindAllStringSubmatch(value, -1)
	for _, m := range matches {
		varName := m[1]

		// Check if the var is defined in vars and its value references package.version.
		if val, ok := cfg.Vars[varName]; ok {
			if strings.Contains(val, "${{package.version}}") {
				return true
			}
		}

		// Check if a var-transform produces this var from package.version.
		for _, vt := range cfg.VarTransforms {
			if vt.To == varName && strings.Contains(vt.From, "${{package.version}}") {
				return true
			}
		}
	}

	return false
}
