#!/usr/bin/env python3
"""Read-only expanded cross-year evaluation of frozen 2025 ten-model candidates.
Run in the compatible 27d-v1 image. All test years must be earlier than 2024.
No model fitting, calibration or threshold selection takes place here.
"""
import argparse, hashlib, json, math, os, pickle, sys, time
from pathlib import Path
import numpy as np
import pandas as pd

NAMES=['KNN','SVM','GNB','LR','DT','RF','AdaBoost','GBDT','XGBoost','LSTM']

def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def regdom(host):
    import tld
    try: return tld.get_tld('http://'+str(host),as_object=True).fld.lower()
    except Exception: return '.'.join(str(host).lower().rstrip('.').split('.')[-2:])
def interval(k,n):
    if not n: return None
    z=1.959963984540054; rate=k/n; den=1+z*z/n
    mid=(rate+z*z/(2*n))/den
    half=z*math.sqrt(rate*(1-rate)/n+z*z/(4*n*n))/den
    return [max(0,mid-half), min(1,mid+half)]
def measure(y,pred):
    y=np.asarray(y); pred=np.asarray(pred)
    tp=int(np.sum((y==1)&(pred==1))); fp=int(np.sum((y==0)&(pred==1)))
    pos=int(np.sum(y==1)); neg=int(np.sum(y==0))
    u1=int(np.sum((y==1)&(pred==2))); u0=int(np.sum((y==0)&(pred==2)))
    return {'n':len(y),'dga':pos,'benign':neg,'tp':tp,'fp':fp,
      'decided_fn':pos-tp-u1,'decided_tn':neg-fp-u0,
      'missed_dga_including_uncertain':pos-tp,'uncertain_dga':u1,'uncertain_benign':u0,
      'recall':tp/pos if pos else None,'fpr':fp/neg if neg else None,
      'precision':tp/(tp+fp) if tp+fp else None,'coverage':float(np.mean(pred!=2)),
      'recall_wilson95':interval(tp,pos),'fpr_wilson95':interval(fp,neg)}
def legacy(P,refs):
    # Vectorized equivalent of the frozen legacy rule; checked against saved outputs.
    labels=(P>0.5).astype(int); pv=np.zeros_like(P)
    for i,name in enumerate(NAMES):
        ref=refs[name]
        for c in (0,1):
            vals=np.sort(ref[ref<=.5] if c==0 else ref[ref>.5]); mask=labels[:,i]==c
            if len(vals):
                pv[mask,i]=((len(vals)-np.searchsorted(vals,P[mask,i],side='left')) if c==0 else np.searchsorted(vals,P[mask,i],side='right'))/len(vals)
    active=np.where(pv>.01,labels,2); valid=active!=2
    rank=np.where(valid,pv,-1.0); none=~valid.any(axis=1); rank[none]=pv[none]
    ix=rank.argmax(axis=1); rows=np.arange(len(P))
    out=np.where(pv[rows,ix]>.5,labels[rows,ix],2)
    unanimous=(active==active[:,0,None]).all(axis=1)&(active[:,0]!=2)
    out[unanimous]=active[unanimous,0]
    return out

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--features',required=True); ap.add_argument('--models',required=True)
    ap.add_argument('--repo',required=True); ap.add_argument('--out',required=True)
    ap.add_argument('--years',nargs='+',type=int,default=list(range(2017,2024))); args=ap.parse_args()
    if any(y>=2024 for y in args.years): raise ValueError('Expanded holdout must exclude previous 2024 test and 2025 development')
    out=Path(args.out); out.mkdir(parents=True,exist_ok=False); start=time.time()
    def log(s):
        print(s,flush=True)
        with (out/'progress.log').open('a',encoding='utf8') as f:f.write(s+'\n')
    base=Path(args.models); os.chdir(args.repo); sys.path.insert(0,args.repo)
    artifacts=[base/(n+'_model.pkl') for n in NAMES[:-1]]+[base/x for x in ('LSTM_model.json','LSTM_model.h5','standardscalar.pkl','meta_logistic.pkl','calibration_reference_scores.npz','metrics.json')]
    before={p.name:sha(p) for p in artifacts}
    report=json.loads((base/'metrics.json').read_text(encoding='utf8'))
    refs=np.load(str(base/'calibration_reference_scores.npz'))
    saved=np.load(str(base/'reloaded_predictions.npz'))
    agreement=float(np.mean(legacy(saved['test_probabilities'],refs)==saved['test_legacy_verdict']))
    if agreement!=1: raise ValueError('Vectorized legacy differs from saved reference')
    df=pd.read_csv(args.features); features=list(df.columns[13:]); assert len(features)==27
    df['canonical_domain']=df.canonical_domain.astype(str).str.lower().str.rstrip('.')
    df['label']=df.label.astype(int); df['family']=df.family.fillna('').astype(str)
    assert not df.canonical_domain.duplicated().any()
    df['regdom']=df.canonical_domain.map(regdom)
    # Conservatively exclude every 2025 row, including ones removed before original fit.
    dev=df[df.dataset_year==2025]; previous=df[df.dataset_year==2024]
    exclude=set(dev.regdom)|set(previous.regdom)
    candidate=df[df.dataset_year.isin(args.years)].copy(); n_initial=len(candidate)
    overlap=candidate.regdom.isin(exclude); n_overlap=int(overlap.sum()); candidate=candidate[~overlap].copy()
    sizes=df.groupby('regdom').label.nunique(); bad=set(sizes[sizes>1].index)
    dg=df[df.label==1].groupby('regdom').family.nunique(); bad |= set(dg[dg>1].index)
    conflict=candidate.regdom.isin(bad); n_conflict=int(conflict.sum()); candidate=candidate[~conflict].copy()
    # One registered domain per test, preferring latest year, to reduce correlated rows.
    candidate=candidate.sort_values(['dataset_year','canonical_domain'],ascending=[False,True])
    dupe=candidate.regdom.duplicated(); n_dupe=int(dupe.sum()); test=candidate[~dupe].copy().reset_index(drop=True)
    assert not set(test.regdom)&exclude
    assert np.isfinite(test[features].to_numpy(float)).all()
    test.drop(columns=features).to_csv(out/'test_manifest.csv',index=False)
    (out/'split_audit.json').write_text(json.dumps({'input_rows':n_initial,'development_or_previous_test_overlap_rows_removed':n_overlap,'conflicting_regdom_rows_removed':n_conflict,'duplicate_test_regdom_rows_removed':n_dupe,'test_rows':len(test),'years':args.years,'development_regdom_overlap_after':0,'previous_test_regdom_overlap_after':0,'legacy_saved_prediction_agreement':agreement},indent=2),encoding='utf8')
    log('Frozen expanded test rows={} benign={} DGA={}'.format(len(test),int((test.label==0).sum()),int((test.label==1).sum())))
    scaler=pickle.load((base/'standardscalar.pkl').open('rb')); X=scaler.transform(test[features].to_numpy(float)); P=[]
    for name in NAMES[:-1]:
        t=time.time(); model=pickle.load((base/(name+'_model.pkl')).open('rb'))
        prob=model.predict_proba(X)[:,1]; P.append(prob)
        np.save(out/(name+'_probability.npy'),prob)
        log('{} completed in {:.1f}s'.format(name,time.time()-t))
    import tensorflow as tf
    tf.config.threading.set_intra_op_parallelism_threads(4); tf.config.threading.set_inter_op_parallelism_threads(1)
    from keras.models import model_from_json
    from keras.preprocessing import sequence
    from feeds.lstm import LSTMClassifier
    helper=LSTMClassifier(); model=model_from_json((base/'LSTM_model.json').read_text()); model.load_weights(str(base/'LSTM_model.h5'))
    seq=[]
    for d in test.domain_name:
        s=helper.data_pro(str(d)); seq.append([helper.valid_chars[c] for c in s])
    seq=sequence.pad_sequences(seq,maxlen=helper.maxlen)
    probs=[]; t=time.time()
    for i in range(0,len(seq),4096):
        probs.append(model.predict(seq[i:i+4096],batch_size=256,verbose=0).reshape(-1))
        log('LSTM {}/{} rows {:.1f}s'.format(min(i+4096,len(seq)),len(seq),time.time()-t))
    P.append(np.concatenate(probs)); P=np.asarray(P).T
    if not np.isfinite(P).all(): raise ValueError('Nonfinite model probabilities')
    verdict=legacy(P,refs); meta=pickle.load((base/'meta_logistic.pkl').open('rb')); mscore=meta.predict_proba(P)[:,1]
    mth=report['calibrated_logistic_meta_2024']['threshold']
    outputs={name:(P[:,i]>=report['all_model_results'][name]['threshold']).astype(int) for i,name in enumerate(NAMES)}
    outputs.update(legacy_pvalue=verdict,calibrated_meta=(mscore>=mth).astype(int))
    y=test.label.to_numpy(int); summaries={}
    for year in ['all']+sorted(set(test.dataset_year)):
        mask=np.ones(len(test),dtype=bool) if year=='all' else (test.dataset_year==year).to_numpy()
        summaries[str(year)]={name:measure(y[mask],pred[mask]) for name,pred in outputs.items()}
    dev_fams=set(dev.loc[dev.label==1,'family']); novelty={}
    for label,mask in [('seen_in_2025_development',(test.label.eq(1)&test.family.isin(dev_fams)).to_numpy()),('unseen_in_2025_development',(test.label.eq(1)&~test.family.isin(dev_fams)).to_numpy())]:
        novelty[label]={'families':int(test.loc[mask,'family'].nunique()),'metrics':{name:measure(y[mask],pred[mask]) for name,pred in outputs.items()} if mask.any() else {}}
    np.savez_compressed(out/'predictions.npz',y=y,years=test.dataset_year.to_numpy(),probabilities=P,legacy_verdict=verdict,meta_score=mscore)
    after={p.name:sha(p) for p in artifacts}; assert before==after
    result={'status':'complete','evaluation_only':True,'training_year':2025,'test_years':args.years,'n':len(test),'metrics_by_year':summaries,'family_novelty':novelty,'frozen_thresholds':{n:report['all_model_results'][n]['threshold'] for n in NAMES},'meta_threshold':mth,'legacy_saved_prediction_agreement':agreement,'input_features_sha256':sha(Path(args.features)),'model_artifact_sha256_before':before,'model_artifacts_unchanged':before==after,'elapsed_seconds':time.time()-start,'limitations':['Earlier-year retrospective tests, not forward-time generalization.','Fixed selected row groups and family-balanced samples, not full yearly populations.','Wilson intervals describe sampled rows only; family dependence and sampling bias are not removed.','No parameter or threshold selected on these test outcomes.','2025 development registrable domains and previous 2024 test domains conservatively excluded.']}
    (out/'metrics.json').write_text(json.dumps(result,indent=2),encoding='utf8')
    log('COMPLETE '+json.dumps(summaries['all']))
if __name__=='__main__':main()
