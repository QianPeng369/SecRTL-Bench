from pathlib import Path

def apply_unified_diff(files: dict[str,str], diff: str, allowed: set[str]) -> dict[str,str]:
    lines=diff.splitlines(keepends=True); out=dict(files); i=0; changed=False
    while i<len(lines):
        if not lines[i].strip() or lines[i].startswith(('diff --git ','index ')): i+=1; continue
        if not lines[i].startswith('--- ') or i+1>=len(lines) or not lines[i+1].startswith('+++ '): raise ValueError('Malformed patch')
        old=lines[i][4:].strip().removeprefix('a/'); new=lines[i+1][4:].strip().removeprefix('b/'); i+=2
        if old!=new or old not in files or old not in allowed: raise ValueError('Unauthorized patch path')
        src=files[old].splitlines(keepends=True); result=[]; cursor=0
        while i<len(lines) and lines[i].startswith('@@'):
            import re
            m=re.match(r'@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@',lines[i]);
            if not m: raise ValueError('Bad hunk')
            start=int(m[1])-1; result.extend(src[cursor:start]); cursor=start; i+=1
            while i<len(lines) and not lines[i].startswith('@@') and not lines[i].startswith('--- '):
                line=lines[i]; i+=1
                if not line or line[0] not in ' +-': raise ValueError('Bad hunk line')
                if line[0] in ' -':
                    if cursor>=len(src) or src[cursor]!=line[1:]: raise ValueError('Patch context mismatch')
                    cursor+=1
                if line[0] in ' +': result.append(line[1:])
        result.extend(src[cursor:]); out[old]=''.join(result); changed=True
    if not changed or out==files: raise ValueError('Patch makes no change')
    return out
