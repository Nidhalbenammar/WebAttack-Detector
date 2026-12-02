# WebAttack-Detector
An intelligent web attack detection and prevention system (IDPS) powered by Python and Machine Learning. It analyzes HTTP requests and web inputs to detect malicious payloads such as SQL Injection, XSS, Path Traversal, and Command Injection, using Scikit-learn for classification and MongoDB for dataset storage.

## Train a basic attack-type classifier

With MongoDB running and documents in the `attacks.webattack_dataset_1000`
collection, install the dependencies and train/test the classifier:

```powershell
python -m pip install -r requirements.txt
python train_detector.py
```

The script reads `payload` and `attack_type` directly from MongoDB, trains a
character TF-IDF/logistic-regression classifier, and prints holdout metrics and
example predictions. To enter your own payloads after training, run:

```powershell
python train_detector.py --interactive
```

The current dataset contains `XSS` and `SQL_INJECTION` examples, so this first
model predicts which of those attack types a payload resembles. It does not
identify benign input or other attack types. The holdout score is an initial
check against records from this dataset, not a measure of real-world
performance.
