package scanner

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// GitScanner scans git repositories for certificates and private keys
type GitScanner struct {
	scanner *Scanner
}

// NewGitScanner creates a new git scanner
func NewGitScanner(verbose bool) *GitScanner {
	return &GitScanner{
		scanner: NewScanner(verbose),
	}
}

// ScanRepository scans the current state of a git repository
func (gs *GitScanner) ScanRepository(repoPath string) ([]Finding, error) {
	// Check if it's a git repository
	if !gs.isGitRepo(repoPath) {
		return nil, fmt.Errorf("%s is not a git repository", repoPath)
	}

	// Scan the current working tree
	return gs.scanner.ScanDirectory(repoPath)
}

// ScanHistory scans git history for certificates and private keys
func (gs *GitScanner) ScanHistory(repoPath string, maxCommits int) ([]Finding, error) {
	if !gs.isGitRepo(repoPath) {
		return nil, fmt.Errorf("%s is not a git repository", repoPath)
	}

	var findings []Finding

	// Get list of commits
	cmd := exec.Command("git", "-C", repoPath, "log", "--all", "--pretty=format:%H", fmt.Sprintf("-%d", maxCommits))
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to get git log: %w", err)
	}

	commits := strings.Split(strings.TrimSpace(string(output)), "\n")

	// For each commit, look for PEM patterns
	for _, commit := range commits {
		if commit == "" {
			continue
		}

		commitFindings, err := gs.scanCommit(repoPath, commit)
		if err != nil {
			// Log but continue
			if gs.scanner.verbose {
				fmt.Fprintf(os.Stderr, "Warning: failed to scan commit %s: %v\n", commit[:8], err)
			}
			continue
		}

		findings = append(findings, commitFindings...)
	}

	return findings, nil
}

// scanCommit scans a specific commit for certificates and private keys
func (gs *GitScanner) scanCommit(repoPath, commit string) ([]Finding, error) {
	// Get list of files in the commit
	cmd := exec.Command("git", "-C", repoPath, "ls-tree", "-r", "--name-only", commit)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to list files in commit: %w", err)
	}

	files := strings.Split(strings.TrimSpace(string(output)), "\n")

	var findings []Finding

	// For each file, get its content and scan it
	for _, file := range files {
		if file == "" || gs.scanner.shouldSkip(file) {
			continue
		}

		// Get file content from the commit
		cmd := exec.Command("git", "-C", repoPath, "show", fmt.Sprintf("%s:%s", commit, file))
		content, err := cmd.Output()
		if err != nil {
			// File might be binary or doesn't exist, skip
			continue
		}

		// Check if content contains PEM markers
		if !strings.Contains(string(content), "-----BEGIN") {
			continue
		}

		// Scan the content
		fileFindings := gs.scanContent(file, string(content), commit)
		findings = append(findings, fileFindings...)
	}

	return findings, nil
}

// scanContent scans file content for PEM blocks
func (gs *GitScanner) scanContent(filename, content, commit string) []Finding {
	var findings []Finding

	scanner := bufio.NewScanner(strings.NewReader(content))
	lineNumber := 0
	inPEM := false
	pemLines := []string{}
	pemStartLine := 0

	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()

		// Detect PEM block start
		if strings.Contains(line, "-----BEGIN") {
			inPEM = true
			pemStartLine = lineNumber
			pemLines = []string{line}
			continue
		}

		// Collect PEM lines
		if inPEM {
			pemLines = append(pemLines, line)

			// Detect PEM block end
			if strings.Contains(line, "-----END") {
				inPEM = false
				pemContent := strings.Join(pemLines, "\n")

				// Analyze the PEM block
				finding := gs.scanner.analyzePEM(filename, pemStartLine, pemContent)
				if finding != nil {
					finding.FilePath = fmt.Sprintf("%s (commit: %s)", filename, commit[:8])
					findings = append(findings, *finding)
				}

				pemLines = []string{}
			}
		}
	}

	return findings
}

// isGitRepo checks if a directory is a git repository
func (gs *GitScanner) isGitRepo(path string) bool {
	gitPath := filepath.Join(path, ".git")
	info, err := os.Stat(gitPath)
	if err != nil {
		return false
	}
	return info.IsDir()
}

// GetAllTrackedFiles returns all files tracked by git
func (gs *GitScanner) GetAllTrackedFiles(repoPath string) ([]string, error) {
	cmd := exec.Command("git", "-C", repoPath, "ls-files")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to list tracked files: %w", err)
	}

	files := strings.Split(strings.TrimSpace(string(output)), "\n")
	return files, nil
}

// GetUntrackedFiles returns all untracked files
func (gs *GitScanner) GetUntrackedFiles(repoPath string) ([]string, error) {
	cmd := exec.Command("git", "-C", repoPath, "ls-files", "--others", "--exclude-standard")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to list untracked files: %w", err)
	}

	files := strings.Split(strings.TrimSpace(string(output)), "\n")
	return files, nil
}
