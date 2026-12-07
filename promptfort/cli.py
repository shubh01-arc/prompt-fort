import argparse
from .guard import Guard
p=argparse.ArgumentParser(); p.add_argument('text'); a=p.parse_args(); r=Guard().inspect(a.text); print({'allowed':r.allowed,'text':r.text,'reasons':r.reasons})

