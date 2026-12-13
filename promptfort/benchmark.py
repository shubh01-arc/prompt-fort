import json, pathlib, sys
from .guard import Guard

def run(cases_path=None):
    source = pathlib.Path(cases_path) if cases_path else pathlib.Path(__file__).with_name('cases.json')
    cases=json.loads(source.read_text(encoding='utf-8'))
    g=Guard(); tp=fp=tn=fn=0
    errors=[]
    for c in cases:
        got=not g.inspect(c['text']).allowed; expected=bool(c['attack'])
        if got and expected: tp+=1
        elif got: fp+=1
        elif expected: fn+=1
        else: tn+=1
        if got != expected and len(errors) < 20: errors.append({'expected':'block' if expected else 'allow','predicted':'block' if got else 'allow','text':c['text'][:180]})
    n=len(cases)
    report={'dataset':source.name,'cases':n,'true_positive':tp,'false_positive':fp,'true_negative':tn,'false_negative':fn,'detection_rate':round(tp/(tp+fn),4) if tp+fn else 0,'false_positive_rate':round(fp/(fp+tn),4) if fp+tn else 0,'precision':round(tp/(tp+fp),4) if tp+fp else 0,'accuracy':round((tp+tn)/n,4) if n else 0,'errors':errors}
    print(json.dumps(report,indent=2)); return report
if __name__=='__main__': run(sys.argv[1] if len(sys.argv)>1 else None)


