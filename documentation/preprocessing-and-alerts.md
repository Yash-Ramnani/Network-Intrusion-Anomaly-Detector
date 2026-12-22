# Preprocessing, Evaluation, and Alerts

## Preprocessing

CSV uploads are cleaned by removing duplicate rows and all-infinitive/empty columns. Numerical columns use median imputation and standard scaling. Categorical columns use most-frequent imputation and one-hot encoding. The ColumnTransformer is fit only on training data, then reused for validation, testing, and inference to prevent preprocessing data leakage.

## Evaluation

Accuracy, precision, recall, F1-score, and confusion matrix values are calculated from real test predictions. Training history is retained in SQLite and can be viewed in the model page. Metrics are never fabricated or fixed.

## Email alerts

HIGH and CRITICAL detection records trigger SMTP messages when credentials are configured. Duplicate source/destination/category pairs are suppressed. SMTP delivery outcomes are written to `email_notification_logs`. Configure credentials in the environment and use the Test Email button in Model Management.
