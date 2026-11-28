# Decrypt the Base64(RC4(key, text)) strings in the current program and annotate Ghidra.
#
# For every encrypted string in .rdata that decrypts to readable text, this script:
#   1. adds an end-of-line comment with the decrypted text at the string itself
#   2. renames the string's label to  enc_<text>
#   3. adds the decrypted text as a comment at every instruction that uses the string
#   4. (optional) finds the global variable that receives the result after the call to the
#      decrypt function and renames it to  str_<text>
#   5. writes a CSV with address, encrypted text, decrypted text and global variable
#
# Written for Ghidra's Jython (Python 2.7) and also valid Python 3 (PyGhidra).
# Nothing in the program is executed; this only reads bytes Ghidra has already loaded.
#
# Usage: Script Manager -> run. It asks for the RC4 key and for the name of the decrypt
# function (rename it in Ghidra first, e.g. decrypt_string). Leave that name empty to skip
# the global-variable renaming.
#@author Rufus Panickal Thomas
#@category Strings
#@keybinding
#@menupath
#@toolbar

import base64
import re

B64 = re.compile(r'^[A-Za-z0-9+/]{2,}={0,2}$')


def rc4(key, data):
    """key, data: lists of ints 0..255 -> list of ints"""
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]
    out = []
    i = j = 0
    for b in data:
        i = (i + 1) & 0xff
        j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xff])
    return out


def looks_encrypted(s):
    body = s.rstrip('=')
    mixed = any(c.isupper() for c in s) and any(c.islower() for c in s)
    return (B64.match(s) is not None and len(s) % 4 == 0
            and any(c.isdigit() or c in '+/=' for c in s)
            and (mixed or s.endswith('='))
            and not all(c in '0123456789abcdefABCDEF' for c in body)
            and len(set(body)) > min(len(body) * 0.5, 16))


def b64_bytes(s):
    body = s.rstrip('=')
    raw = base64.b64decode(body + '=' * (-len(body) % 4))
    return [ord(c) if isinstance(c, str) else c for c in raw]   # py2 str / py3 bytes


def printable(vals):
    if not vals:
        return 0.0
    ok = sum(1 for c in vals if 32 <= c < 127 or c in (9, 10, 13))
    return float(ok) / len(vals)


def safe_name(text, prefix):
    n = re.sub(r'[^A-Za-z0-9]+', '_', text).strip('_')[:40]
    return prefix + (n if n else 'empty')


def block_name(addr):
    b = currentProgram.getMemory().getBlock(addr)
    return b.getName() if b else ''


def make_label(addr, name):
    """create a unique primary label; returns the name actually used or None"""
    cand, k = name, 2
    while len(getSymbols(cand, None)) > 0:
        cand = '%s_%d' % (name, k)
        k += 1
    try:
        createLabel(addr, cand, True)
        return cand
    except Exception as e:
        print('  [!] could not label %s as %s: %s' % (addr, cand, e))
        return None


def rdata_strings(min_len=4):
    """(address, text) for every printable ASCII run in .rdata - scans the raw bytes, so it
    also finds short strings that Ghidra did not define as string data"""
    out = []
    for block in currentProgram.getMemory().getBlocks():
        if block.getName() != '.rdata' or not block.isInitialized():
            continue
        size = int(block.getSize())
        arr = getBytes(block.getStart(), size)
        blob = ''.join(chr(b & 0xff) for b in arr)
        for m in re.finditer(r'[\x20-\x7e]{%d,}' % min_len, blob):
            out.append((block.getStart().add(m.start()), m.group()))
    return out


def find_result_global(start_addr, decrypt_name, max_insns=60):
    """walk forward from the instruction that loads the encrypted string; after the CALL to
    the decrypt function, the first reference into .data/.bss is the global that receives
    the decrypted string"""
    insn = getInstructionAt(start_addr)
    seen_call = False
    for _ in range(max_insns):
        if insn is None:
            return None
        if insn.getFlowType().isCall():
            for ref in insn.getReferencesFrom():
                f = getFunctionAt(ref.getToAddress())
                if f is not None and f.getName().lower() == decrypt_name.lower():
                    seen_call = True
        elif seen_call:
            for ref in insn.getReferencesFrom():
                to = ref.getToAddress()
                if to.isMemoryAddress() and block_name(to) in ('.data', '.bss'):
                    return to
        insn = insn.getNext()
    return None


def main():
    key_text = askString('RC4 key', 'Key used to decrypt the strings:')
    decrypt_name = askString('Decrypt function',
                             'Name of the decrypt function (e.g. decrypt_string), or "-" to skip renaming globals:')
    rename_globals = decrypt_name.strip() not in ('', '-')
    key = [ord(c) for c in key_text]

    rows, done, skipped = [], 0, 0
    tx = currentProgram.startTransaction('Annotate RC4 strings')
    ok = False
    try:
        for addr, s in rdata_strings():
            if monitor.isCancelled():
                break
            if not looks_encrypted(s):
                continue
            try:
                plain = rc4(key, b64_bytes(s))
            except Exception:
                continue
            if printable(plain) < 0.9:
                skipped += 1
                continue
            text = ''.join(chr(c) for c in plain)
            setEOLComment(addr, 'decrypted: ' + text)
            make_label(addr, safe_name(text, 'enc_'))

            refs = [r.getFromAddress() for r in getReferencesTo(addr)]
            for frm in refs:
                setEOLComment(frm, 'decrypts to: "%s"' % text)

            glob_txt = ''
            if rename_globals and refs:
                g = find_result_global(max(refs, key=lambda a: a.getOffset()), decrypt_name.strip())
                if g is not None:
                    used = make_label(g, safe_name(text, 'str_'))
                    setPlateComment(g, 'Decrypted at runtime: "%s"' % text)
                    glob_txt = '%s (%s)' % (g, used or '')
            rows.append((str(addr), s, text, glob_txt))
            done += 1
        ok = True
    finally:
        currentProgram.endTransaction(tx, ok)

    try:
        out = askFile('Save results as CSV (Cancel to skip)', 'Save')
    except Exception:
        out = None
    if out is not None:
        f = open(out.getAbsolutePath(), 'w')
        f.write('address,encrypted,decrypted,global\n')
        for r in rows:
            f.write(','.join('"%s"' % x.replace('"', '""') for x in r) + '\n')
        f.close()
        print('CSV written to ' + out.getAbsolutePath())
    print('Annotated %d strings (%d encrypted-looking strings did not decrypt with this key).' % (done, skipped))


try:
    main()
except Exception as e:
    if 'Cancelled' in str(type(e)) or 'CancelledException' in str(e):
        print('Cancelled.')
    else:
        raise
