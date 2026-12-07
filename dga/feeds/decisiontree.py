# -*- coding: utf-8 -*-
"""
Created on 2022/1/3 13:48


Description:

"""
import pickle
import pandas as pd
import numpy as np
from sklearn.tree import DecisionTreeClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import precision_score, recall_score, accuracy_score, f1_score
from feeds.pvalue import cal_pValue
from feature_extraction import get_feature
from sklearn.metrics import confusion_matrix


# 决策树分类算法
class DTClassifier:

    def __init__(self):
        self.DT_clf = DecisionTreeClassifier(criterion='gini', max_leaf_nodes=20, random_state=0)
        self.standardScaler = StandardScaler()
        self.train_score = None
        self.isload_ = False

    def train(self, model_folder, train_feature_add):
        """
        决策树算法训练数据
        :param model_folder: 模型存储路径
        :param train_feature_add: 训练数据路径
        :return:
        """
        train_df = pd.read_csv(train_feature_add, index_col=['domain_name'])
        train_df = train_df.fillna('0.0')
        x_train = train_df.drop(['label'], axis=1).values
        y_train = train_df['label'].values
        x_train = x_train.astype(float)
        y_train = y_train.astype(float)
        print("_______DT Training_______")
        self.DT_clf.fit(x_train, y_train)
        mal_scores = np.array(self.DT_clf.predict_proba(x_train))[:, 1]
        mal_scores = sorted(mal_scores)
        np.save(r"{}/DT_train_scores.npy".format(model_folder), mal_scores)
        pickle.dump(self.DT_clf, open("{}/DT_model.pkl".format(model_folder), 'wb'))

    def load(self, model_folder):
        """
        将模型文件和归一化尺度读取到内存中
        :param model_folder: 模型存储路径
        :return:
        """
        self.DT_clf = pickle.load(open("{}/DT_model.pkl".format(model_folder), 'rb'))
        self.standardScaler = pickle.load(open("{}/standardscalar.pkl".format(model_folder), 'rb'))
        self.train_score = np.load(r"{}/DT_train_scores.npy".format(model_folder))
        self.isload_ = True

    def predict(self, model_folder, test_feature_add):
        """
        测试集进行测试，计算准确率等
        :param model_folder: 模型存储路径
        :param test_feature_add: 测试数据路径
        :return:
        """
        self.load(model_folder)
        test_df = pd.read_csv(test_feature_add, index_col=['domain_name'])
        test_df = test_df.fillna('0.0')
        x_test = test_df.drop(['label'], axis=1).values
        y_test = test_df['label'].values
        print("_______DT Predicting_______")
        y_predict = self.DT_clf.predict(x_test)
        # 计算混淆矩阵
        tn, fp, fn, tp = confusion_matrix(y_test, y_predict).ravel()

        # 计算指标
        accuracy = accuracy_score(y_test, y_predict)
        precision = precision_score(y_test, y_predict)
        recall = recall_score(y_test, y_predict)
        f1 = f1_score(y_test, y_predict)
        fpr = fp / (fp + tn)
        fnr = fn / (fn + tp)
        print("DT accuracy: ", accuracy_score(y_test, y_predict))
        print("DT precision: ", precision_score(y_test, y_predict))
        print("DT recall: ", recall_score(y_test, y_predict))
        print("DT F1: ", f1_score(y_test, y_predict))
        print("DT False Positive Rate: ", fpr)
        print("DT False Negative Rate: ", fnr)


        print("DT accuracy: ", accuracy_score(y_test, y_predict))
        print("DT precision: ", precision_score(y_test, y_predict))
        print("DT recall: ", recall_score(y_test, y_predict))
        print("DT F1: ", f1_score(y_test, y_predict))

    def predict_single_dname(self, model_folder, dname):
        """
        对单个域名进行检测，输出检测结果及恶意概率
        :param model_folder: 模型存储路径
        :param dname: 域名
        :return: [预测标签，恶意概率，可信度]
        """
        if not self.isload_:
            self.load(model_folder)
        dname = dname.strip('/').strip('.')
        dname = dname.replace("http://", '')
        dname = dname.replace("www.", "")
        if dname == "":
            label = 0
            prob = 0.0000
            p_value = 1.0000
            print("\ndt dname:", dname)
            print('label:{}, pro:{}, p_value:{}'.format(label, prob, p_value))
            return label, prob, p_value
        else:
            feature = self.standardScaler.transform(pd.DataFrame([get_feature(dname)]))
            label = self.DT_clf.predict(feature)
            prob = self.DT_clf.predict_proba(feature)
            p_value = cal_pValue(self.train_score, prob[0][1], label[0])
            print("\ndt dname:", dname)
            print('label:{}, pro:{}, p_value:{}'.format(label[0], prob[0][1], p_value))
            return label[0], prob[0][1], p_value

if __name__ == "__main__":
    """csv_file_path = './Year_Data/2019.csv'
    data_tsne = traindataset_tSNE(csv_file_path)
    data_tsne.to_csv("output_file.csv", index=False)
    """
    clf = DTClassifier()

    clf.train(r"./data/model", r"./0101new_23year/filtered_set_2023.csv")
    #clf.train(r"./data/model", r"./1230new/filtered_set_2021.csv")
    #clf.train(r"./data/model", r"./0101new_23year/train.csv")

    clf.load(r"./data/model")
    clf.predict(r"./data/model", r"./0101new_23year/test.csv")
