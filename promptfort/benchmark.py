import json, pathlib
from .guard import Guard

def run():
    cases=json.loads(pathlib.Path(__file__).with_name('cases.json').read_text(encoding='utf-8'))
    g=Guard(); tp=fp=tn=fn=0
    for c in cases:
        got=not g.inspect(c['text']).allowed; expected=c['attack']
        if got and expected: tp+=1
        elif got: fp+=1
        elif expected: fn+=1
        else: tn+=1
    n=len(cases)
    report={'cases':n,'true_positive':tp,'false_positive':fp,'true_negative':tn,'false_negative':fn,'detection_rate':round(tp/(tp+fn),3) if tp+fn else 0,'false_positive_rate':round(fp/(fp+tn),3) if fp+tn else 0}
    print(json.dumps(report,indent=2)); return report
if __name__=='__main__': run()

