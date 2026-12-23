from types import SimpleNamespace
from unittest.mock import MagicMock
from app.stats_repository import StatsRepository

def test_named_totals_are_separate_from_top_ten():
 cur=MagicMock()
 cur.fetchone.side_effect=[{'value':1000},{'value':200}]+[{'value':100}]*4
 cur.fetchall.side_effect=[[{f:'A','count':75}] for f in ('category','platform','family','filetype')]+[[]]
 data=StatsRepository(SimpleNamespace(stats_replica_user='readonly'))._sample_stats(cur)
 assert data['distribution_totals']==dict.fromkeys(('category','platform','family','filetype'),100)
 assert data['family']==[{'name':'A','count':75}]
 sqls=[c.args[0] for c in cur.execute.call_args_list]
 for field in ('category','platform','family','filetype'):
  queries=[s for s in sqls if f'sample_{field}_stats' in s]
  assert len(queries)==2
  assert queries[0].split('WHERE ')[1]==queries[1].split('WHERE ')[1].split(' GROUP BY')[0]
  assert 'UNKNOWN' in queries[0]
  assert 'LIMIT 10' in queries[1]

def test_public_stats_includes_totals_but_no_private_fields():
 import ast,asyncio
 from pathlib import Path
 tree=ast.parse((Path(__file__).resolve().parents[1]/'main.py').read_text(encoding='utf8'))
 node=next(n for n in tree.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='public_stats')
 node.decorator_list=[]
 scope={'stats_cache':{'available':True,'samples':{'distribution_totals':{'family':100},'secret':'private'},'domains':{'secret':'private'}}}
 exec(compile(ast.Module(body=[node],type_ignores=[]),'public_stats','exec'),scope)
 result=asyncio.run(scope['public_stats']())
 assert result['samples']=={'distribution_totals':{'family':100}}
 assert result['domains']=={}
