# -*- coding: utf-8 -*-
"""
Created on Fri Apr 26 16:34:44 2019
@author: ELİF NUR
"""

import numpy as np
import matplotlib.pyplot as plt
from sklearn.metrics import roc_auc_score, roc_curve, confusion_matrix, classification_report

class Model():
    def __init__(self, X_train, X_test, y_train, y_test, modelName, classNames):
        self.X_train = X_train
        self.X_test = X_test
        self.y_train = y_train
        self.y_test = y_test
        self.model = modelName
        self.classNames = classNames

        self.model.fit(self.X_train, self.y_train)
        self.score = self.model.score(self.X_test, self.y_test)
        self.predict = self.model.predict(self.X_test)
        self.y_true = self.y_test

        print("Accuracy:", self.score)

        self.confusionMatrix()

    def confusionMatrix(self):
        # Ensure all class labels are considered
        cm = confusion_matrix(self.y_true, self.predict, labels=self.classNames)
        f, ax = plt.subplots(figsize=(6, 6))
        ax.imshow(cm, interpolation='none', cmap=plt.cm.terrain)
        plt.title("Confusion Matrix - Test Data")
        plt.ylabel('True label')
        plt.xlabel('Predicted label')
        tick_marks = np.arange(len(self.classNames))
        plt.xticks(tick_marks, self.classNames, rotation=0)
        plt.yticks(tick_marks, self.classNames)

        for i in range(len(cm)):
            for j in range(len(cm)):
                plt.text(j, i, f"{cm[i][j]}", ha="center", va="center", color="black")
        plt.show()

    def roc(self):
        if hasattr(self.model, "predict_proba"):
            self.probs = self.model.predict_proba(self.X_test)[:, 1]
            self.roc_auc = roc_auc_score(self.y_test, self.probs)
            self.fpr, self.tpr, _ = roc_curve(self.y_true, self.probs)

            plt.plot(self.fpr, self.tpr, label='AUC = %0.4f' % self.roc_auc, color='navy')
            plt.plot([0, 1], [0, 1], 'r--')
            plt.title('ROC Curve')
            plt.xlabel('False Positive Rate')
            plt.ylabel('True Positive Rate')
            plt.legend(loc="lower right")
            plt.show()
        else:
            print("Model does not support probability prediction for ROC curve.")

    def prfTable(self):
        print(classification_report(self.y_test, self.predict, target_names=self.classNames))
