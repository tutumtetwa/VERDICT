"""Measure the spam model honestly: 5-fold stratified cross-validation on the 5,572-message
SMS Spam Collection. Run: python evaluate.py"""
from sklearn.model_selection import StratifiedKFold, cross_validate

import spam_engine

X, y = spam_engine.load_dataset()
scores = cross_validate(spam_engine.build_model(), X, y, scoring=["precision", "recall", "f1", "accuracy"],
                        cv=StratifiedKFold(5, shuffle=True, random_state=42))
print(f"{len(X)} messages ({int(y.sum())} spam), 5-fold cross-validation, spam class:")
for k in ("precision", "recall", "f1", "accuracy"):
    print(f"  {k:9} {scores['test_' + k].mean():.3f}")
