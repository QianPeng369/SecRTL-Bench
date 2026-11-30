import re
from pathlib import Path

def analyze_files(root: Path, files: list[str], top: str) -> dict:
    modules=[]; ports=[]; registers=[]; assigns=[]; limitations=[]
    for name in files:
        text=(root/name).read_text(errors='replace')
        for m in re.finditer(r'\bmodule\s+([A-Za-z_$][\w$]*)',text): modules.append({'name':m.group(1),'file':name,'line':text[:m.start()].count('\n')+1})
        for m in re.finditer(r'\b(reg|logic)\s*(?:\[[^]]+\])?\s+([A-Za-z_$][\w$]*)',text): registers.append({'name':m.group(2),'kind':m.group(1),'file':name,'line':text[:m.start()].count('\n')+1})
        for m in re.finditer(r'\bassign\s+([\w$]+)\s*=\s*([^;]+)',text): assigns.append({'lhs':m.group(1),'rhs':m.group(2).strip(),'file':name,'line':text[:m.start()].count('\n')+1})
    limitations.append('Source parser is conservative regex fallback; full HDL AST/CDG is not available')
    return {'top_module':top,'modules':modules,'ports':ports,'registers':registers,'assignments':assigns,'data_dependencies':[],'control_dependencies':[],'sequential_dependencies':[],'limitations':limitations}
