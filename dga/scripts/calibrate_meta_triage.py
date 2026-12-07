#!/usr/bin/env python3
import argparse,json,os,sys,pickle,time
from pathlib import Path
import numpy as np,pandas as pd
ap=argparse.ArgumentParser();ap.add_argument('--features',required=True);ap.add_argument('--models',required=True);ap.add_argument('--repo',required=True);ap.add_argument('--out',required=True);a=ap.parse_args()
base=Path(a.models); out=Path(a.out);out.mkdir(parents=True,exist_ok=True); os.chdir(a.repo);sys.path.insert(0,a.repo)
import hashlib,tld
SEED=20261203
FEATURES=['domain_len','sld_len','tld_len','uni_domain','uni_sld','uni_tld','flag_dga','flag_dig','sym','hex','dig','vow','con','rep_char_ratio','cons_con_ratio','cons_dig_ratio','tokens_sld','digits_sld','ent','gni','cer','gram2_med','gram3_med','gram2_cmed','gram3_cmed','hmm_prob','sld_gib']
MODELS=[('KNN','feeds.knn','KNNClassifier','KNN_clf'),('SVM','feeds.svm','SVMClassifier','SVM_clf'),('GNB','feeds.naivebayes','GNBClassifier','GNB_clf'),('LR','feeds.logisticregression','LRClassifier','LR_clf'),('DT','feeds.decisiontree','DTClassifier','DT_clf'),('RF','feeds.randomforest','RFClassifier','RF_clf'),('AdaBoost','feeds.adaboost','ADABoostClassifier','AdaBoost_clf'),('GBDT','feeds.gbdt','GBDTClassifier','GBDT_clf'),('XGBoost','feeds.my_xgboost','XGBoostClassifier','XGBoost_clf')]
def regdom(d):
 try:return tld.get_tld('http://'+d,as_object=True).fld.lower()
 except Exception:return '.'.join(d.lower().rstrip('.').split('.')[-2:])
def stable(s):return int(hashlib.sha256((str(SEED)+'|'+str(s)).encode()).hexdigest()[:16],16)/float(0xffffffffffffffff)
def group_assign(df):
 dga=df[df.label==1]; fam_counts=dga.groupby('family').size().to_dict()
 bins={'fit':[],'meta':[],'cal':[]};counts={'fit':0,'meta':0,'cal':0};targets={'fit':.6,'meta':.2,'cal':.2};total=sum(fam_counts.values())
 items=sorted(fam_counts.items(),key=lambda kv:(-kv[1],hashlib.sha256((str(SEED)+kv[0]).encode()).hexdigest()))
 for fam,n in items:
  key=min(counts,key=lambda k:counts[k]/(targets[k]*total));bins[key].append(fam);counts[key]+=n
 def part(fams):return dga[dga.family.isin(fams)].copy()
 benign=df[df.label==0].copy();benign['part']=['fit' if stable('b:'+x)<.6 else ('meta' if stable('b:'+x)<.8 else 'cal') for x in benign.regdom]
 return part(bins['fit']),pd.concat([part(bins['meta']),benign[benign.part=='meta']],ignore_index=True),pd.concat([part(bins['cal']),benign[benign.part=='cal']],ignore_index=True)
from keras.models import model_from_json
from keras.preprocessing import sequence
from feeds.lstm import LSTMClassifier
D=pd.read_csv(a.features); D=D[D.dataset_year.isin([2024,2025])].copy();D['canonical_domain']=D.canonical_domain.astype(str).str.lower().str.rstrip('.');D['label']=D.label.astype(int);D['family']=D.family.fillna('').astype(str);D['regdom']=D.canonical_domain.map(regdom)
bad=[]
for rd,g in D.groupby('regdom'):
 if g.label.nunique()>1 or (g.label.eq(1).any() and g.loc[g.label.eq(1),'family'].nunique()>1):bad.append(rd)
D=D[~D.regdom.isin(set(bad))]; test=D[D.dataset_year.eq(2024)]; Y=D[D.dataset_year.eq(2025)].copy();Y=Y[~Y.regdom.isin(set(test.regdom))].copy();fit,meta,cal=group_assign(Y)
base_metrics=json.loads((base/'metrics.json').read_text()); scaler=pickle.load((base/'standardscalar.pkl').open('rb'));X=scaler.transform(cal[FEATURES].to_numpy(float));P=[]
for name,*_ in MODELS:
 m=pickle.load((base/(name+'_model.pkl')).open('rb'));P.append(m.predict_proba(X)[:,1])
h=LSTMClassifier();lm=model_from_json((base/'LSTM_model.json').read_text());lm.load_weights(str(base/'LSTM_model.h5')); seqs=[]
for d in cal.domain_name:
 s=h.data_pro(str(d));seqs.append([h.valid_chars[c] for c in s])
seqs=sequence.pad_sequences(seqs,maxlen=h.maxlen);P.append(lm.predict(seqs,batch_size=256,verbose=0).reshape(-1));P=np.asarray(P).T
meta_model=pickle.load((base/'meta_logistic.pkl').open('rb'));s=meta_model.predict_proba(P)[:,1];y=cal.label.to_numpy(int)
# choose high cutoff among calibration scores to maximize explicit DGA recall under benign FPR <= 10%; midpoint handling aligns >= threshold operation.
vals=np.unique(s); candidates=[]
for th in vals:
 pred=s>=th; fpr=float(pred[y==0].mean());rec=float(pred[y==1].mean())
 if fpr<=.10:candidates.append((rec,-fpr,float(th),fpr))
high=max(candidates)[2]
# low cutoff: choose highest cutoff that yields >=95% DGA risk coverage (positive or review), maximizing confidently-benign coverage.
low_candidates=[]
for th in vals[vals<=high]:
 risk=s>=th; tpr=float(risk[y==1].mean())
 if tpr>=.95: low_candidates.append((float(th),float(risk[y==0].mean()),tpr))
low=max(low_candidates,key=lambda x:x[0]) if low_candidates else (float(vals.min()),1.0,1.0)
pred=np.where(s<low[0],0,np.where(s>=high,1,2))
def metrics(mask):
 yy=y[mask];pp=pred[mask];risk=pp!=0; dga=pp==1
 return {'n':int(mask.sum()),'benign':int((yy==0).sum()),'dga':int((yy==1).sum()),'explicit_dga_recall':float(dga[yy==1].mean()),'explicit_dga_fpr':float(dga[yy==0].mean()),'risk_coverage_recall_including_suspicious':float(risk[yy==1].mean()),'risk_false_alert_rate_including_suspicious':float(risk[yy==0].mean()),'review_rate':float((pp==2).mean()),'benign_clear_rate':float((pp[yy==0]==0).mean()),'dga_review_rate':float((pp[yy==1]==2).mean())}
result={'thresholds_selected_only_on_2025_calibration':{'benign_below':low[0],'dga_at_or_above':high,'middle':'suspicious','high_threshold_cal_fpr':max(c[3] for c in candidates if c[2]==high),'low_threshold_cal_dga_risk_coverage':low[2],'low_threshold_cal_benign_risk_alert_rate':low[1]},'calibration_metrics':metrics(np.ones(len(y),bool)),'n_fit_meta_cal':{'fit':len(fit),'meta':len(meta),'cal':len(cal)},'limitations':['One previously used calibration split; tuning diagnostics, not final untouched test.','Two cutoff objective fixes high-zone benign FPR at <=10% and targets >=95% DGA risk coverage; suspicious risk alerts are reported separately and must not be presented as confirmed detection.']}
(out/'triage_calibration.json').write_text(json.dumps(result,indent=2),encoding='utf8');np.savez_compressed(out/'cal_scores.npz',scores=s,y=y)
print(json.dumps(result,indent=2))
