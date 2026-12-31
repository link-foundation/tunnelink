import { stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import path from 'node:path';
import { glob, hasMagic } from 'glob';

// Follow directory links unless they lead back to a directory on this path.
// Independent links to the same target still have distinct archive names.
function isCycle(entry) {
  if (!entry.isSymbolicLink()) {
    return false;
  }
  const target = entry.realpathSync();
  if (!target) {
    return true;
  }
  for (let parent = entry.parent; parent; parent = parent.parent) {
    if (parent.realpathSync()?.fullpath() === target.fullpath()) {
      return true;
    }
  }
  return false;
}

// Keep the static prefixes even for a single nested match. The uploader uses
// these to retain the directory layout of Android and other build artifacts.
export function create(input, options) {
  const patterns = [];
  const roots = new Set();
  const settings = {
    absolute: true,
    follow: options.followSymbolicLinks,
    nodir: true,
    ignore: { childrenIgnored: isCycle },
    dot: !options.excludeHiddenFiles,
    windowsPathsNoEscape: process.platform === 'win32',
    nobrace: true,
    noext: true,
  };
  for (const line of input.split(/\r?\n/)) {
    const value = line.trim();
    if (!value || value.startsWith('#')) {
      continue;
    }
    const exclude = value.startsWith('!');
    const name = exclude ? value.slice(1).trim() : value;
    if (!name) {
      throw new Error('Missing artifact exclusion pattern');
    }
    const pattern = path.resolve(
      name.replace(/^~(?=[/\\]|$)/, () => homedir())
    );
    if (!exclude) {
      let root = pattern;
      while (hasMagic(root, settings)) {
        root = path.dirname(root);
      }
      roots.add(root);
    }
    patterns.push({ pattern, exclude });
  }
  return {
    getSearchPaths: () => [...roots],
    async glob() {
      const files = new Set();
      for (const { pattern, exclude } of patterns) {
        const matches = await glob(
          options.implicitDescendants
            ? [pattern, path.join(pattern, '**')]
            : pattern,
          settings
        );
        for (const file of matches) {
          if (exclude) {
            files.delete(file);
            continue;
          }
          if (
            options.excludeHiddenFiles &&
            file.split(path.sep).some((part) => part.startsWith('.'))
          ) {
            continue;
          }
          try {
            if ((await stat(file)).isFile()) {
              files.add(file);
            }
          } catch (error) {
            if (!options.omitBrokenSymbolicLinks || error.code !== 'ENOENT') {
              throw error;
            }
          }
        }
      }
      return [...files];
    },
  };
}
