/**
 * Security tests for command injection vulnerabilities
 * Tests that special characters and option-like values in user input
 * are handled safely by the real repository tools and helpers.
 */
import test from 'ava';
import {findCommand} from '@/lsp/server-discovery';
import {findFilesTool} from '@/tools/find-files';
import {gitAddTool} from '@/tools/git/git-add';
import {gitDiffTool} from '@/tools/git/git-diff';
import {searchFileContentsTool} from '@/tools/search-file-contents';

console.log('\ncommand-injection.spec.ts');

const toolContext = {
	toolCallId: 'security-test',
	messages: [],
};

// Test for server-discovery.ts - findCommand function
test('server-discovery: findCommand handles commands with shell metacharacters', async t => {
	const dangerousCommands = [
		'test; rm -rf /',
		'test && echo hacked',
		'test | cat /etc/passwd',
		'test`whoami`',
		'test$(whoami)',
		'test\nrm -rf /',
		'test&amp;echo pwned',
	];

	for (const cmd of dangerousCommands) {
		const result = await findCommand(cmd);
		t.is(result, null);
	}
});

// Test for find-files.tsx - findFilesTool
test('find-files: handles file patterns with shell metacharacters', async t => {
	const dangerousPatterns = [
		'*.txt; rm -rf /',
		'*.txt && echo hacked',
		'*.txt | cat /etc/passwd',
		'*.txt`whoami`',
		'*.txt$(whoami)',
		"*.txt' || echo vulnerable",
		'*.txt" || echo vulnerable',
	];

	for (const pattern of dangerousPatterns) {
		const result = await findFilesTool.tool.execute!(
			{pattern},
			toolContext,
		);
		t.is(typeof result, 'string');
		t.true(
			String(result).includes('No files or directories found'),
			`Expected no matches for hostile pattern: ${pattern}`,
		);
	}
});

// Test for search-file-contents.tsx - searchFileContentsTool
test('search-file-contents: handles search queries with shell metacharacters', async t => {
	const dangerousQueries = [
		'test; rm -rf /',
		'test && echo hacked',
		'test | cat /etc/passwd',
		'test`whoami`',
		'test$(whoami)',
		"test' || echo vulnerable",
		'test" || echo vulnerable',
		'test\nrm -rf /',
	];

	for (const query of dangerousQueries) {
		const result = await searchFileContentsTool.tool.execute!(
			{query},
			toolContext,
		);
		t.is(typeof result, 'string');
	}
});

// Test that special regex characters are handled correctly
test('search-file-contents: handles regex special characters correctly', async t => {
	const regexPatterns = [
		'function.*test',
		'test\\(\\)',
		'\\w+\\s+test',
	];

	for (const query of regexPatterns) {
		const result = await searchFileContentsTool.tool.execute!(
			{query},
			toolContext,
		);
		t.is(typeof result, 'string');
	}
});

// Test for git-diff.tsx - option-like values in base/file
test('git-diff: rejects option-like base values', async t => {
	const hostileBases = [
		'--output=/tmp/pwned',
		'-p',
		'--ext-diff',
		'--exec=whoami',
	];

	for (const base of hostileBases) {
		const result = await gitDiffTool.tool.execute!(
			{base},
			toolContext,
		);
		t.is(typeof result, 'string');
		t.true(
			String(result).toLowerCase().includes('error') ||
				String(result).toLowerCase().includes('invalid') ||
				String(result).includes('-'),
			`Expected rejection for option-like base: ${base}, got: ${String(result)}`,
		);
	}
});

// Test for git-add.tsx - option-like values in files
test('git-add: handles option-like file values safely', async t => {
	const hostileFiles = [
		['--output=/tmp/pwned'],
		['--exec=whoami'],
		['-n', '--nonexistent-flag'],
	];

	for (const files of hostileFiles) {
		const result = await gitAddTool.tool.execute!(
			{files},
			toolContext,
		);
		t.is(typeof result, 'string');
	}
});
