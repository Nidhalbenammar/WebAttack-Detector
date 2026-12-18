# WebAttack-Detector
An intelligent web attack detection and prevention system (IDPS) powered by Python and Machine Learning. It analyzes HTTP requests and web inputs to detect malicious payloads such as SQL Injection, XSS, Path Traversal, and Command Injection, using Scikit-learn for classification and MongoDB for dataset storage.

## Train the attack and subtype classifier

With MongoDB running and the new 5,000-document
`attacks.webattack_dataset_5000_v2` collection available, install the
dependencies and train/test the classifier:

```powershell
python -m pip install -r requirements.txt
python train_detector.py
```

The script reads `payload`, `attack_type`, and `sub_attack_type` directly from
MongoDB, then trains a character TF-IDF/logistic-regression classifier for
combined attack/subtype labels such as `XSS/REFLECTED_XSS` and
`SQL_INJECTION/BLIND_BOOLEAN`. It prints holdout metrics and example
predictions. To enter your own payloads after training, run:

```powershell
python train_detector.py --interactive
```

The V2 dataset includes BENIGN, XSS, and SQL_INJECTION records, with subtype
labels for SQL and XSS. The holdout score is an initial check against records
from this dataset, not a measure of real-world performance.
