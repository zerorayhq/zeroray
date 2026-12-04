# One image for the contact service (default command) and the mail bridge job (command: python mailbridge.py).
FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY github_issues.py contact.py mailbridge.py ./
USER 65532:65532
CMD ["python", "contact.py"]
