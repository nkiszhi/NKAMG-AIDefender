import test from 'node:test'
import assert from 'node:assert/strict'
import { readDroppedFiles } from '../src/droppedFiles.js'

const fileEntry = name => ({ name, isFile: true, file: resolve => resolve({ name, size: 4 }) })
function directory(name, pages) {
  return { name, isDirectory: true, createReader: () => {
    const pending = [...pages, []]
    return { readEntries: resolve => resolve(pending.shift()) }
  } }
}
const transfer = entries => ({ items: entries.map(entry => ({ kind: 'file', webkitGetAsEntry: () => entry })) })

test('single file and browser fallback use the existing file object', async () => {
  const file = { name: 'a.exe', size: 4 }
  assert.equal((await readDroppedFiles({ files: [file] })).files[0], file)
  assert.equal((await readDroppedFiles(transfer([fileEntry('a.exe')]))).files[0].name, 'a.exe')
})
test('folder traversal preserves nested paths and reads all directory pages', async () => {
  const root = directory('root', [[fileEntry('a.exe')], [directory('sub', [[fileEntry('b.exe')]])]])
  const result = await readDroppedFiles(transfer([root]), { allowDirectories: true, maxFiles: 100 })
  assert.equal(result.hasDirectory, true)
  assert.deepEqual(result.files.map(file => file.webkitRelativePath), ['root/a.exe', 'root/sub/b.exe'])
})
test('basic users cannot traverse directories or submit multiple files', async () => {
  await assert.rejects(readDroppedFiles(transfer([directory('root', [])])), /权限/)
  await assert.rejects(readDroppedFiles(transfer([fileEntry('a'), fileEntry('b')])), /最多选择 1/)
})
test('limits, empty directories and read failures are reported', async () => {
  await assert.rejects(readDroppedFiles(transfer([directory('root', [[fileEntry('a'), fileEntry('b')]])]),
    { allowDirectories: true, maxFiles: 1 }), /最多选择 1/)
  await assert.rejects(readDroppedFiles(transfer([directory('empty', [])]), { allowDirectories: true }), /未读取到/)
  const broken = { name: 'bad', isFile: true, file: (_, reject) => reject(new Error('read failed')) }
  await assert.rejects(readDroppedFiles(transfer([broken])), /read failed/)
})
