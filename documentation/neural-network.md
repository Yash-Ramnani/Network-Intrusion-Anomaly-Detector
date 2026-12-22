# Neural Network and Detection

The system uses a Keras Sequential network when TensorFlow is available. The architecture begins with the one-dimensional preprocessed feature count, then Dense(128) and Dense(64) ReLU layers with dropout. Binary tasks use one sigmoid output; multiclass tasks use one softmax output per represented attack class. The default optimizer is Adam.

When TensorFlow is unavailable, the application uses a scikit-learn Logistic Regression fallback to keep the workflow functional on unsupported Python runtimes. This is reported explicitly in model status and is not represented as a TensorFlow model.

Detection scores are confidence estimates from the selected model. The severity rule is:

- LOW: normal traffic or confidence below 0.70
- MEDIUM: confidence at least 0.70
- HIGH: confidence at least 0.85
- CRITICAL: confidence at least 0.95

Only attack labels represented in the training target column can be predicted as categories. Unseen attack categories are not invented.
