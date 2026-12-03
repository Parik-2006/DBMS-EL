"""
Report-only evaluation of the Primary Analysis Random Forest (Task 7).

Reproduces the production training exactly (same 10 features, same CSV, same
70/30 split with random_state=42, same hyper-parameters) on a private copy and
reports: confusion matrices, per-class precision/recall/F1, cross-validation,
leakage and generalization checks, feature importance, scheme sensitivity,
threshold coverage and optional external unseen-URL evaluation.

It NEVER modifies the served model, the dataset or the 0.75 threshold.

    python manage.py evaluate_rf_model
    python manage.py evaluate_rf_model --json out.json \
        --external-benign tranco_top-1m.csv --external-phishing openphish.txt --external-limit 300
"""
import json
import re

import numpy as np
import pandas as pd
from django.core.management.base import BaseCommand

CLASSES = ['Benign', 'Defacement', 'Phishing', 'Malware']
LABEL_IDS = {'benign': 0, 'defacement': 1, 'phishing': 2, 'malware': 3}


def _features(urls):
    from User.services.ml_service import MLPredictionService
    rows = [MLPredictionService.extract_pari_features(str(u)) for u in urls]
    return pd.DataFrame(rows, columns=MLPredictionService.PARI_FEATURE_NAMES)


def _model():
    from sklearn.ensemble import RandomForestClassifier
    return RandomForestClassifier(n_estimators=50, max_depth=15, min_samples_split=10, min_samples_leaf=5,
                                  n_jobs=1, random_state=42)


def _report(y_true, y_pred, labels=(0, 1, 2, 3)):
    from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=list(labels), zero_division=0)
    return {
        'accuracy': round(float(accuracy_score(y_true, y_pred)), 4),
        'macro_f1': round(float(np.mean(f)), 4),
        'per_class': {CLASSES[l]: {'precision': round(float(p[i]), 3), 'recall': round(float(r[i]), 3),
                                   'f1': round(float(f[i]), 3), 'support': int(s[i])}
                      for i, l in enumerate(labels)},
        'confusion_matrix': {'labels': [CLASSES[l] for l in labels],
                             'rows_true_cols_pred': confusion_matrix(y_true, y_pred, labels=list(labels)).tolist()},
    }


def _registered_domain(url):
    from User.services.domain_normalization import registered_domain_for
    u = str(url)
    try:
        return registered_domain_for(u if '://' in u else 'http://' + u) or u
    except Exception:
        return u


class Command(BaseCommand):
    help = "Report-only evaluation of the Random Forest (does not change the model or the threshold)."

    def add_arguments(self, parser):
        parser.add_argument('--json', help='Write the full report to this JSON file')
        parser.add_argument('--external-benign', help='Tranco-style CSV (rank,domain) of benign domains')
        parser.add_argument('--external-phishing', help='Text file with one phishing URL per line (e.g. OpenPhish)')
        parser.add_argument('--external-limit', type=int, default=300)

    def handle(self, *args, **opts):
        from sklearn.model_selection import GroupKFold, StratifiedKFold, cross_val_predict, train_test_split
        from User.services import get_confidence_threshold
        from User.views import DATASET_PATH

        threshold = float(get_confidence_threshold())
        data = pd.read_csv(DATASET_PATH, encoding='utf-8-sig')
        data = data[data['type'].isin(LABEL_IDS)].reset_index(drop=True)
        y = data['type'].map(LABEL_IDS).astype(int).values
        X = _features(data['url'])
        report = {'dataset': {'path': str(DATASET_PATH), 'rows': int(len(data)),
                              'class_counts': data['type'].value_counts().to_dict(),
                              'duplicate_urls': int(data['url'].duplicated().sum())},
                  'threshold': threshold}

        # --- dataset quality / artifacts --------------------------------------
        has_scheme = data['url'].str.match(r'^https?://')
        report['dataset']['fraction_with_scheme_by_class'] = (
            has_scheme.groupby(data['type']).mean().round(3).to_dict())
        report['dataset']['abnormal_url_equals_has_scheme'] = bool((X['abnormal_url'].astype(bool) == has_scheme).all())
        report['dataset']['distinct_url_region_values'] = int(X['url_region'].nunique())
        report['dataset']['distinct_root_domain_hashes'] = int(X['root_domain'].nunique())

        # --- 1. production split (exactly as trained) -------------------------
        x_tr, x_te, y_tr, y_te, u_tr, u_te = train_test_split(X, y, data['url'], test_size=0.3, random_state=42)
        model = _model().fit(x_tr, y_tr)
        proba = model.predict_proba(x_te)
        pred = model.classes_[proba.argmax(1)]
        conf = proba.max(1)
        report['production_split'] = {'train_rows': int(len(x_tr)), 'test_rows': int(len(x_te)),
                                      **_report(y_te, pred)}
        confident = conf >= threshold
        report['threshold_analysis'] = {
            str(t): {'coverage_confident': round(float((conf >= t).mean()), 3),
                     'accuracy_when_confident': (round(float((pred[conf >= t] == y_te[conf >= t]).mean()), 3)
                                                 if (conf >= t).any() else None),
                     'accuracy_when_uncertain': (round(float((pred[conf < t] == y_te[conf < t]).mean()), 3)
                                                 if (conf < t).any() else None)}
            for t in (0.5, 0.6, 0.7, 0.75, 0.8, 0.9)}
        report['production_split']['confident_wrong_examples'] = [
            {'url': str(u)[:120], 'true': CLASSES[t], 'pred': CLASSES[p], 'confidence': round(float(c), 3)}
            for u, t, p, c, ok in zip(u_te, y_te, pred, conf, confident) if ok and t != p][:15]
        report['feature_importance'] = dict(sorted(
            ((n, round(float(v), 4)) for n, v in zip(X.columns, model.feature_importances_)),
            key=lambda kv: -kv[1]))

        # --- 2. leakage & generalization --------------------------------------
        dom = data['url'].map(_registered_domain)
        tr_dom = set(dom.iloc[x_tr.index])
        te_dom = dom.iloc[x_te.index]
        report['leakage'] = {
            'test_urls_also_in_train': int(len(set(u_te) & set(u_tr))),
            'test_rows_whose_registered_domain_is_in_train': int(te_dom.isin(tr_dom).sum()),
        }
        skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        cv_pred = cross_val_predict(_model(), X, y, cv=skf)
        report['cv_stratified_5fold'] = _report(y, cv_pred)
        gkf = GroupKFold(n_splits=5)
        gk_pred = cross_val_predict(_model(), X, y, cv=gkf, groups=dom)
        report['cv_grouped_by_registered_domain'] = _report(y, gk_pred)

        # --- 3. ablations (artifact dependence) --------------------------------
        ablations = {
            'without_scheme_artifacts(abnormal_url,secure_http)': ['abnormal_url', 'secure_http'],
            'without_domain_hash(root_domain,url_region)': ['root_domain', 'url_region'],
            'lexical_only': ['abnormal_url', 'secure_http', 'root_domain', 'url_region'],
        }
        report['ablation_cv_stratified_5fold_macro_f1'] = {
            name: _report(y, cross_val_predict(_model(), X.drop(columns=cols), y, cv=skf))['macro_f1']
            for name, cols in ablations.items()}

        # --- 4. scheme sensitivity: same URL, different spelling ---------------
        def strip(u):
            return re.sub(r'^https?://', '', str(u))
        test_urls = list(u_te)
        variants = {'as_given': test_urls, 'scheme_stripped': [strip(u) for u in test_urls],
                    'http_prefixed': ['http://' + strip(u) for u in test_urls],
                    'https_prefixed': ['https://' + strip(u) for u in test_urls]}
        preds = {k: model.predict(_features(v)) for k, v in variants.items()}
        report['scheme_sensitivity'] = {
            k: {'accuracy': round(float((preds[k] == y_te).mean()), 3),
                'prediction_changed_vs_as_given': round(float((preds[k] != preds['as_given']).mean()), 3),
                'predicted_distribution': {CLASSES[c]: int((preds[k] == c).sum()) for c in range(4)}}
            for k in variants}

        # --- 5. representative real-scan URLs ---------------------------------
        probes = ['www.rvce.edu.in', 'https://www.rvce.edu.in/', 'https://www.instagram.com/god_raptor_18/',
                  'signin.eby.de.zukruygxctzmmqi.civpro.co.za', 'https://signin.eby.de.zukruygxctzmmqi.civpro.co.za/',
                  'https://github.com/', 'github.com', 'http://www.pashminaonline.com/pure-pashminas',
                  'https://www.google.com/', 'http://paypal.com.secure-login.xyz/webscr']
        pp = model.predict_proba(_features(probes))
        report['probe_urls'] = [{'url': u, 'pred': CLASSES[model.classes_[r.argmax()]],
                                 'confidence': round(float(r.max()), 3)} for u, r in zip(probes, pp)]

        # --- 6. external unseen URLs (optional, strings only; never fetched) ---
        ext_urls, ext_y = [], []
        limit = opts['external_limit']
        if opts.get('external_benign'):
            tranco = pd.read_csv(opts['external_benign'], header=None, names=['rank', 'domain'], nrows=limit)
            ext_urls += list(tranco['domain']); ext_y += [0] * len(tranco)
        if opts.get('external_phishing'):
            with open(opts['external_phishing'], encoding='utf-8', errors='replace') as fh:
                phish = [ln.strip() for ln in fh if ln.strip().startswith(('http://', 'https://'))][:limit]
            ext_urls += phish; ext_y += [2] * len(phish)
        if ext_urls:
            ep = model.predict_proba(_features(ext_urls))
            epred = model.classes_[ep.argmax(1)]
            econf = ep.max(1)
            ext = _report(np.array(ext_y), epred)
            ext['note'] = ('Benign = Tranco top domains (bare domains); Phishing = OpenPhish community feed. '
                           'URLs were only parsed, never requested.')
            ext['coverage_confident_at_threshold'] = round(float((econf >= threshold).mean()), 3)
            mask = econf >= threshold
            ext['accuracy_when_confident'] = (round(float((epred[mask] == np.array(ext_y)[mask]).mean()), 3)
                                              if mask.any() else None)
            report['external_unseen'] = ext

        self.stdout.write(json.dumps(report, indent=2, default=str))
        if opts.get('json'):
            with open(opts['json'], 'w', encoding='utf-8') as fh:
                json.dump(report, fh, indent=2, default=str)
