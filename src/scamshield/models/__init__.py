"""Classical ML baselines (milestone 3.2). Trained offline by eval/ scripts; not yet wired
into the API (fusion decision D5 comes after baselines are compared on real data).

SECURITY: model files are saved with joblib (pickle). Loading a pickle can run arbitrary
code, so only ever load model files you trained yourself. Never accept them from others.
"""
