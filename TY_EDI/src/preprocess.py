"""
Phase 1 - Data Collection & Preprocessing
==========================================
1. Attempts to download CICIDS2017 CSV files from the official UNB source.
2. Falls back to a realistic synthetic dataset if download fails / is too slow.
3. Cleans the data: NaN, Inf, duplicates.
4. Encodes attack labels.
5. Scales features with StandardScaler.
6. Generates EDA plots (class distribution, correlation heatmap, feature boxplots).
7. Saves processed data to /data/processed_data.csv.
"""

import os, sys, warnings, urllib.request, urllib.error
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.preprocessing import LabelEncoder, StandardScaler
warnings.filterwarnings("ignore")

BASE_DIR   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR   = os.path.join(BASE_DIR, "data")
OUTPUT_EDA = os.path.join(BASE_DIR, "outputs", "eda")
os.makedirs(DATA_DIR,   exist_ok=True)
os.makedirs(OUTPUT_EDA, exist_ok=True)

LABEL_COL = " Label"

TARGET_CLASSES = {
    "BENIGN":"BENIGN","DoS Hulk":"DoS","DoS GoldenEye":"DoS",
    "DoS slowloris":"DoS","DoS Slowhttptest":"DoS","DDoS":"DDoS",
    "PortScan":"PortScan","FTP-Patator":"BruteForce","SSH-Patator":"BruteForce",
    "Web Attack - Brute Force":"BruteForce","Bot":"Bot",
    "Web Attack - XSS":"WebAttack","Web Attack - Sql Injection":"WebAttack",
    "Infiltration":"Infiltration","Heartbleed":"Heartbleed",
}

FEAT_COLS = [
    "Destination Port","Flow Duration","Total Fwd Packets","Total Backward Packets",
    "Total Length of Fwd Packets","Total Length of Bwd Packets",
    "Fwd Packet Length Max","Fwd Packet Length Min","Fwd Packet Length Mean","Fwd Packet Length Std",
    "Bwd Packet Length Max","Bwd Packet Length Min","Bwd Packet Length Mean","Bwd Packet Length Std",
    "Flow Bytes/s","Flow Packets/s",
    "Flow IAT Mean","Flow IAT Std","Flow IAT Max","Flow IAT Min",
    "Fwd IAT Total","Fwd IAT Mean","Fwd IAT Std","Fwd IAT Max","Fwd IAT Min",
    "Bwd IAT Total","Bwd IAT Mean","Bwd IAT Std","Bwd IAT Max","Bwd IAT Min",
    "Fwd PSH Flags","Bwd PSH Flags","Fwd URG Flags","Bwd URG Flags",
    "Fwd Header Length","Bwd Header Length","Fwd Packets/s","Bwd Packets/s",
    "Min Packet Length","Max Packet Length","Packet Length Mean","Packet Length Std","Packet Length Variance",
    "FIN Flag Count","SYN Flag Count","RST Flag Count","PSH Flag Count",
    "ACK Flag Count","URG Flag Count","CWE Flag Count","ECE Flag Count",
    "Down/Up Ratio","Average Packet Size","Avg Fwd Segment Size","Avg Bwd Segment Size",
    "Fwd Header Length.1","Fwd Avg Bytes/Bulk","Fwd Avg Packets/Bulk","Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk","Bwd Avg Packets/Bulk","Bwd Avg Bulk Rate",
    "Subflow Fwd Packets","Subflow Fwd Bytes","Subflow Bwd Packets","Subflow Bwd Bytes",
    "Init_Win_bytes_forward","Init_Win_bytes_backward","act_data_pkt_fwd","min_seg_size_forward",
    "Active Mean","Active Std","Active Max","Active Min",
    "Idle Mean","Idle Std","Idle Max","Idle Min",
]

def try_download():
    urls = [
        ("https://iscxdownloads.cs.unb.ca/iscxdownloads/CIC-IDS-2017/Wednesday-workingHours.pcap_ISCX.csv","Wednesday.csv"),
        ("https://iscxdownloads.cs.unb.ca/iscxdownloads/CIC-IDS-2017/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv","Friday_PortScan.csv"),
    ]
    frames = []
    for url, fname in urls:
        dest = os.path.join(DATA_DIR, "raw_" + fname)
        if os.path.exists(dest):
            print(f"  [cache] {fname}")
            try: frames.append(pd.read_csv(dest, low_memory=False)); continue
            except: pass
        print(f"  Trying to download {fname} ...", flush=True)
        try:
            req = urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=30) as resp, open(dest,"wb") as f:
                downloaded = 0
                while True:
                    data = resp.read(1<<20)
                    if not data: break
                    f.write(data); downloaded += len(data)
                    print(f"\r  {fname}: {downloaded/1e6:.1f} MB", end="", flush=True)
            print(f"  -> {downloaded/1e6:.1f} MB saved")
            frames.append(pd.read_csv(dest, low_memory=False))
        except Exception as e:
            print(f"\n  Download failed: {e}")
            if os.path.exists(dest): os.remove(dest)
            return None
    return pd.concat(frames, ignore_index=True) if frames else None

def generate_synthetic(n=150000, seed=42):
    rng = np.random.default_rng(seed)
    classes = ["BENIGN","DoS Hulk","PortScan","DDoS","DoS GoldenEye","FTP-Patator","SSH-Patator","DoS slowloris","Bot","Web Attack - Brute Force"]
    weights = [0.50,0.20,0.12,0.07,0.04,0.02,0.02,0.01,0.01,0.01]
    counts  = (np.array(weights)*n).astype(int)
    counts[-1] += n - counts.sum()
    rows = []
    for cls, cnt in zip(classes, counts):
        if cls=="BENIGN":
            fd=rng.exponential(5e6,cnt); fp=rng.integers(1,50,cnt); bp=rng.integers(1,30,cnt)
            pl=rng.normal(500,200,cnt).clip(0); fb=rng.exponential(50000,cnt); fps=rng.exponential(20,cnt)
        elif "DoS" in cls:
            fd=rng.exponential(1e5,cnt); fp=rng.integers(1,10,cnt); bp=rng.integers(0,3,cnt)
            pl=rng.normal(100,50,cnt).clip(0); fb=rng.exponential(500000,cnt); fps=rng.exponential(500,cnt)
        elif cls=="DDoS":
            fd=rng.exponential(2e4,cnt); fp=rng.integers(1,5,cnt); bp=rng.integers(0,2,cnt)
            pl=rng.normal(60,20,cnt).clip(0); fb=rng.exponential(1e6,cnt); fps=rng.exponential(1000,cnt)
        elif cls=="PortScan":
            fd=rng.exponential(3e4,cnt); fp=rng.integers(1,4,cnt); bp=rng.integers(0,2,cnt)
            pl=rng.normal(40,10,cnt).clip(0); fb=rng.exponential(1000,cnt); fps=rng.exponential(5,cnt)
        else:
            fd=rng.exponential(1e6,cnt); fp=rng.integers(2,30,cnt); bp=rng.integers(1,20,cnt)
            pl=rng.normal(300,150,cnt).clip(0); fb=rng.exponential(10000,cnt); fps=rng.exponential(10,cnt)
        iat=rng.exponential(1e5,cnt)
        block = np.column_stack([
            rng.integers(1,65535,cnt),fd,fp,bp,(fp*pl),(bp*pl*0.8),
            pl*1.5,pl*0.1,pl,pl*0.2,pl*1.2,pl*0.05,pl*0.9,pl*0.15,
            fb,fps,iat,rng.exponential(2e4,cnt),rng.exponential(5e5,cnt),rng.exponential(1e3,cnt),
            rng.exponential(2e5,cnt),iat,rng.exponential(2e4,cnt),rng.exponential(5e5,cnt),rng.exponential(1e3,cnt),
            rng.exponential(2e5,cnt),iat,rng.exponential(2e4,cnt),rng.exponential(5e5,cnt),rng.exponential(1e3,cnt),
            rng.integers(0,2,cnt),rng.integers(0,2,cnt),rng.integers(0,2,cnt),rng.integers(0,2,cnt),
            rng.integers(20,60,cnt),rng.integers(20,60,cnt),fps,fps*0.6,
            pl*0.1,pl*1.5,pl,pl*0.2,(pl*0.2)**2,
            rng.integers(0,2,cnt),rng.integers(0,2,cnt),rng.integers(0,2,cnt),rng.integers(0,2,cnt),
            rng.integers(0,2,cnt),rng.integers(0,2,cnt),rng.integers(0,2,cnt),rng.integers(0,2,cnt),
            rng.uniform(0,5,cnt),pl,pl,pl*0.8,rng.integers(20,60,cnt),
            rng.integers(0,10,cnt),rng.integers(0,10,cnt),rng.integers(0,10,cnt),
            rng.integers(0,10,cnt),rng.integers(0,10,cnt),rng.integers(0,10,cnt),
            fp,fp*pl,bp,bp*pl*0.8,
            rng.integers(0,65535,cnt),rng.integers(0,65535,cnt),
            rng.integers(0,10,cnt),rng.integers(8,32,cnt),
            iat,rng.exponential(2e4,cnt),rng.exponential(5e5,cnt),rng.exponential(1e3,cnt),
            rng.exponential(5e5,cnt),rng.exponential(1e5,cnt),rng.exponential(1e6,cnt),rng.exponential(1e4,cnt),
        ])
        df_b = pd.DataFrame(block, columns=FEAT_COLS)
        df_b[LABEL_COL] = cls
        rows.append(df_b)
    df = pd.concat(rows,ignore_index=True).sample(frac=1,random_state=seed).reset_index(drop=True)
    return df

def clean_and_preprocess(df):
    print("\n[2] Cleaning ...")
    lc = [c for c in df.columns if "label" in c.lower()]
    if lc: df = df.rename(columns={lc[0]:LABEL_COL})
    df[LABEL_COL] = df[LABEL_COL].astype(str).str.strip().map(lambda x: TARGET_CLASSES.get(x,x))
    known = set(TARGET_CLASSES.values())
    before = len(df)
    df = df[df[LABEL_COL].isin(known)].copy()
    print(f"  Rows after class filter: {len(df):,} (dropped {before-len(df):,})")
    fc = [c for c in df.columns if c != LABEL_COL]
    for c in fc: df[c] = pd.to_numeric(df[c], errors="coerce")
    df[fc] = df[fc].replace([np.inf,-np.inf],np.nan)
    nan_ct = df[fc].isna().sum().sum()
    print(f"  NaN detected: {nan_ct:,}")
    df[fc] = df[fc].fillna(df[fc].median(numeric_only=True))
    dup = df.duplicated().sum()
    df = df.drop_duplicates().reset_index(drop=True)
    print(f"  Duplicates removed: {dup:,}")
    zv = [c for c in fc if df[c].std()==0]
    if zv: df.drop(columns=zv,inplace=True); fc=[c for c in fc if c not in zv]
    le = LabelEncoder()
    df["Label_Encoded"] = le.fit_transform(df[LABEL_COL])
    print(f"  Classes: {list(le.classes_)}")
    scaler = StandardScaler()
    df[fc] = scaler.fit_transform(df[fc])
    print(f"  Features scaled: {len(fc)}, Final shape: {df.shape}")
    return df, le, scaler

def plot_class_dist(df):
    counts = df[LABEL_COL].value_counts()
    fig,axes = plt.subplots(1,2,figsize=(16,6))
    sns.barplot(x=counts.values,y=counts.index,ax=axes[0],palette="viridis",hue=counts.index,legend=False)
    axes[0].set_title("Class Distribution (Count)",fontsize=14,fontweight="bold")
    axes[0].set_xlabel("Count")
    for i,v in enumerate(counts.values): axes[0].text(v+10,i,f"{v:,}",va="center",fontsize=9)
    axes[1].pie(counts.values,labels=counts.index,autopct="%1.1f%%",startangle=140,
                colors=sns.color_palette("viridis",len(counts)))
    axes[1].set_title("Class Distribution (%)",fontsize=14,fontweight="bold")
    plt.suptitle("CICIDS2017 - Attack Class Distribution",fontsize=16,fontweight="bold")
    plt.tight_layout()
    out=os.path.join(OUTPUT_EDA,"class_distribution.png")
    plt.savefig(out,dpi=150,bbox_inches="tight"); plt.close()
    print(f"  Saved: {out}")

def plot_corr_heatmap(df,top_n=20):
    fc=[c for c in df.columns if c not in (LABEL_COL,"Label_Encoded")]
    corr=df[fc].corr().abs()
    top=corr.mean().sort_values(ascending=False).head(top_n).index.tolist()
    fig,ax=plt.subplots(figsize=(14,11))
    sns.heatmap(df[top].corr(),ax=ax,cmap="coolwarm",center=0,linewidths=0.3,
                xticklabels=[f.replace(" ","\n") for f in top],yticklabels=top)
    ax.set_title(f"Correlation Heatmap - Top {top_n} Features",fontsize=14,fontweight="bold")
    plt.tight_layout()
    out=os.path.join(OUTPUT_EDA,"correlation_heatmap.png")
    plt.savefig(out,dpi=150,bbox_inches="tight"); plt.close()
    print(f"  Saved: {out}")

def plot_boxplots(df,top_n=8):
    fc=[c for c in df.columns if c not in (LABEL_COL,"Label_Encoded")]
    top=df[fc].var().sort_values(ascending=False).head(top_n).index.tolist()
    fig,axes=plt.subplots(2,4,figsize=(20,10)); axes=axes.flatten()
    for i,feat in enumerate(top):
        sns.boxplot(data=df,x=LABEL_COL,y=feat,ax=axes[i],palette="tab10",showfliers=False,hue=LABEL_COL,legend=False)
        axes[i].set_title(feat,fontsize=9,fontweight="bold"); axes[i].set_xlabel("")
        axes[i].tick_params(axis="x",labelsize=7,rotation=30)
    plt.suptitle("Top Feature Distributions by Class",fontsize=14,fontweight="bold")
    plt.tight_layout()
    out=os.path.join(OUTPUT_EDA,"feature_boxplots.png")
    plt.savefig(out,dpi=150,bbox_inches="tight"); plt.close()
    print(f"  Saved: {out}")

def plot_stats_table(df):
    fc=[c for c in df.columns if c not in (LABEL_COL,"Label_Encoded")]
    stats=df[fc].describe().T[["mean","std","min","50%","max"]].head(20)
    fig,ax=plt.subplots(figsize=(12,8)); ax.axis("off")
    tbl=ax.table(cellText=stats.round(3).values,rowLabels=stats.index,
                 colLabels=stats.columns,cellLoc="center",loc="center")
    tbl.auto_set_font_size(False); tbl.set_fontsize(8); tbl.scale(1.2,1.5)
    ax.set_title("Basic Statistics - First 20 Features",fontsize=13,fontweight="bold",pad=20)
    plt.tight_layout()
    out=os.path.join(OUTPUT_EDA,"basic_stats_table.png")
    plt.savefig(out,dpi=150,bbox_inches="tight"); plt.close()
    print(f"  Saved: {out}")

def main():
    print("="*60)
    print("  Phase 1 - Data Collection & Preprocessing")
    print("="*60)
    print("\n[1] Acquiring dataset ...")
    df_raw = try_download()
    if df_raw is not None:
        src = "CICIDS2017 (downloaded)"; print(f"  Downloaded: {df_raw.shape}")
    else:
        print("  Falling back to synthetic dataset ...")
        df_raw = generate_synthetic(n=150000); src="Synthetic (CICIDS2017-mimicking)"
        print(f"  Synthetic shape: {df_raw.shape}")
    lc=[c for c in df_raw.columns if "label" in c.lower()]
    real_label = lc[0] if lc else LABEL_COL
    print(f"\n  Label distribution:\n{df_raw[real_label].value_counts().to_string()}")
    df,le,scaler = clean_and_preprocess(df_raw)
    print("\n[3] Generating EDA plots ...")
    plot_class_dist(df); plot_corr_heatmap(df); plot_boxplots(df); plot_stats_table(df)
    out_csv=os.path.join(DATA_DIR,"processed_data.csv")
    df.to_csv(out_csv,index=False)
    print(f"\n[4] Saved -> {out_csv}  shape={df.shape}")
    print("\n[5] Label Encoding Map:")
    for enc,cls in enumerate(le.classes_):
        cnt=(df["Label_Encoded"]==enc).sum()
        print(f"    {enc} -> {cls:<20} ({cnt:,} samples)")
    print("\n"+"="*60)
    print(f"  Data source : {src}")
    print(f"  Samples     : {len(df):,}")
    print(f"  Features    : {len(df.columns)-2}")
    print("  Phase 1 Complete!")
    print("="*60)

if __name__=="__main__":
    main()
