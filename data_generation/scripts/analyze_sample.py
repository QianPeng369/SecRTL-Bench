from pathlib import Path
import json
from rtlbench.dataset.corpus import Corpus
from rtlbench.analysis.rtl_graph import analyze_files
from rtlbench.agents.rtl_security import run_a1
from rtlbench.agents.cwe_contract import build_query
from rtlbench.analysis.cwe_retrieval import CWEIndex
from rtlbench.config import load_config


def analyze_sample(config:dict, sample_id:str, output:Path):
    corpus=Corpus(Path(config['paths']['corpus'])); workspace=output/'rtl'; output.mkdir(parents=True,exist_ok=True)
    ip=corpus.materialize(sample_id,workspace); graph,profile=run_a1(workspace,ip['build'])
    cwe=CWEIndex(Path(config['paths']['cwe'])); candidates=cwe.retrieve(build_query(profile,graph),int(config['cwe']['top_k']))
    (output/'ip.json').write_text(json.dumps(ip,indent=2)+'\n'); (output/'rtl_graph.json').write_text(json.dumps(graph,indent=2)+'\n'); (output/'assets.json').write_text(json.dumps(profile,indent=2)+'\n'); (output/'cwe_candidates.json').write_text(json.dumps(candidates,indent=2)+'\n')
    return {'ip':ip,'graph':graph,'profile':profile,'candidates':candidates}


def main():
    import argparse
    p=argparse.ArgumentParser(); p.add_argument('sample_id'); p.add_argument('--config',type=Path); p.add_argument('--output',type=Path,required=True)
    a=p.parse_args(); result=analyze_sample(load_config(a.config),a.sample_id,a.output); print(json.dumps({'sample_id':a.sample_id,'assets':len(result['profile']['assets']),'candidates':len(result['candidates'])}))

if __name__=='__main__': main()
