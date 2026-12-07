# -*- coding: utf-8 -*-
"""
Created on 2022/1/3 13:59


Description:

"""
import pickle
import pandas as pd
import numpy as np
from sklearn.ensemble import AdaBoostClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import precision_score, recall_score, accuracy_score, f1_score
from feeds.pvalue import cal_pValue
from feature_extraction import get_feature
from sklearn.metrics import confusion_matrix
import re
import pickle
import math
import wordfreq
import operator
import string
import tld
import csv
import numpy as np
import pandas as pd
from configparser import ConfigParser
from collections import Counter, defaultdict
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.manifold import TSNE
import matplotlib.pyplot as plt
from sklearn.cluster import DBSCAN
import matplotlib.pyplot as plt
from sklearn.metrics import pairwise_distances
from sklearn.neighbors import NearestNeighbors
from sklearn.neighbors import KernelDensity
from sklearn.preprocessing import LabelEncoder
# import umap
from sklearn.decomposition import KernelPCA
from sklearn.preprocessing import StandardScaler
from sklearn.manifold import LocallyLinearEmbedding
from sklearn.neighbors import NeighborhoodComponentsAnalysis
from sklearn.cluster import KMeans
from sklearn.cluster import SpectralClustering
from sklearn.cluster import MiniBatchKMeans
from scipy.stats import norm
from matplotlib.colors import LinearSegmentedColormap, Normalize


# AdaBoost算法
class ADABoostClassifier:

    def __init__(self):
        self.AdaBoost_clf = AdaBoostClassifier(n_estimators=100, learning_rate=0.8)
        self.standard_scaler_add = StandardScaler()
        self.train_score = None
        self.isload_ = False

    def train(self, model_folder, train_feature_add):
        """
        AdaBoost算法训练数据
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
        print("_______AdaBoost Training_______")
        self.AdaBoost_clf.fit(x_train, y_train)
        mal_scores = np.array(self.AdaBoost_clf.predict_proba(x_train))[:, 1]
        mal_scores = sorted(mal_scores)
        np.save(r"{}/AdaBoost_train_scores.npy".format(model_folder), mal_scores)
        pickle.dump(self.AdaBoost_clf, open("{}/AdaBoost_model.pkl".format(model_folder), 'wb'))

    def load(self, model_folder):
        """
        将模型文件和归一化尺度读取到内存中
        :param model_folder: 模型存储路径
        :return:
        """
        self.AdaBoost_clf = pickle.load(open("{}/AdaBoost_model.pkl".format(model_folder), 'rb'))
        self.standardScaler = pickle.load(open("{}/standardscalar.pkl".format(model_folder), 'rb'))
        self.train_score = np.load(r"{}/AdaBoost_train_scores.npy".format(model_folder))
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
        print("_______AdaBoost Predicting_______")
        y_predict = self.AdaBoost_clf.predict(x_test)
        # 计算混淆矩阵
        tn, fp, fn, tp = confusion_matrix(y_test, y_predict).ravel()

        # 计算指标
        accuracy = accuracy_score(y_test, y_predict)
        precision = precision_score(y_test, y_predict)
        recall = recall_score(y_test, y_predict)
        f1 = f1_score(y_test, y_predict)
        fpr = fp / (fp + tn)
        fnr = fn / (fn + tp)
        print("ADA accuracy: ", accuracy_score(y_test, y_predict))
        print("ADA precision: ", precision_score(y_test, y_predict))
        print("ADA recall: ", recall_score(y_test, y_predict))
        print("ADA F1: ", f1_score(y_test, y_predict))
        print("ADA False Positive Rate: ", fpr)
        print("ADA False Negative Rate: ", fnr)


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
            print("\nAdaBoost dname:", dname)
            print('label:{}, pro:{}, p_value:{}'.format(label, prob, p_value))
            return label, prob, p_value
        else:
            feature = self.standardScaler.transform(pd.DataFrame([get_feature(dname)]))
            label = self.AdaBoost_clf.predict(feature)
            prob = self.AdaBoost_clf.predict_proba(feature)
            p_value = cal_pValue(self.train_score, prob[0][1], label[0])
            print("\nAdaBoost dname:", dname)
            print('label:{}, pro:{}, p_value:{}'.format(label[0], prob[0][1], p_value))
            return label[0], prob[0][1], p_value

def traindataset_tSNE(csv_file_path):
    # 加载CSV文件
    # 读取训练集数据
    # global data_tsne
    df = pd.read_csv(csv_file_path)

    # /home/dym/恶意域名检测/代码/web_dga/data/features/raw_test_features.csv
    # 提取特征列
    data = df.iloc[:, 2:]  # 假设前两列是标签和域名，所以从第3列开始提取特征
    # 假设标签存储在 'label' 列中
    labels = df["label"]

    # 创建一个t-SNE模型
    # n_components：指定要降维到的目标维度数。
    # random_state：这个参数用于控制随机性。
    # perplexity：高维空间中每个对象的有效邻居数量
    # distance metric：距离度量，'euclidean' 欧氏距离
    tsne = TSNE(n_components=2, perplexity=100, metric='euclidean',random_state=42,learning_rate=1500)
    # 对数据进行降维
    data_tsne = tsne.fit_transform(data)

    # 创建一个新的DataFrame包含降维后的数据
    tsne_df = pd.DataFrame(data_tsne, columns=["Dimension 1", "Dimension 2"])
    tsne_df["Label"] = labels
    # 不需要保留原始域名列，因为 t-SNE 主要关注数据的分布和相似性，而不是域名本身

    # 可视化
    plt.figure(figsize=(8, 6))
    colors = ['b', 'g', 'r', 'c', 'm', 'y', 'k']

    # 根据标签着色数据点
    for i, label in enumerate(df['label'].unique()):
        plt.scatter(tsne_df.loc[tsne_df['Label'] == label, 'Dimension 1'],
                tsne_df.loc[tsne_df['Label'] == label, 'Dimension 2'],
                c=colors[i],
                label=label,
                s=5)

    plt.title('t-SNE Visualization')
    # 二维投影
    # 生成的二维散点图反映了原始高维数据点之间的相似性和距离关系
    # 保留数据点之间的相似性关系
    plt.xlabel('Dimension 1')
    plt.ylabel('Dimension 2')
    plt.legend()
    plt.savefig('TSNE_2019and2020.png')
    plt.show()

    """
    降维后使用DBSCAN进行聚类

    """
    # 初始化DBSCAN模型
    dbscan = DBSCAN(eps=5, min_samples=10)
    # 对降维后的数据进行DBSCAN聚类
    labels_p = dbscan.fit_predict(data_tsne)
    # 将聚类结果添加到原始数据中

    data["Cluster"] = labels_p
    # 绘制散点图，每个聚类用不同颜色表示
    plt.scatter(data_tsne[:, 0], data_tsne[:, 1], c=labels_p)
    plt.title("t-SNE with DBSCAN Clustering")
    plt.xlabel("Dimension 1")
    plt.ylabel("Dimension 2")
    plt.savefig('TSNE_DBSCAN_2019and2020.png')
    plt.show()
    # 返回降维后的结果
    return tsne_df



if __name__ == "__main__":
    """
    csv_file_path = './1227new/2019_2020_6000test.csv'
    data_tsne = traindataset_tSNE(csv_file_path)
    data_tsne.to_csv("./1227new/output_file.csv", index=False)
    """

    clf = ADABoostClassifier()
    clf.train(r"./data/model", r"./0102new_20year/filtered_set_2020.csv")
    #clf.train(r"./data/model", r"./1230new/filtered_set_2021.csv")
    #clf.train(r"./data/model", r"./0102new_20year/train.csv")

    clf.load(r"./data/model")
    clf.predict(r"./data/model", r"./0102new_20year/test.csv")
