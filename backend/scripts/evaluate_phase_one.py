import json

from app.services.evaluation_service import evaluate_detection


if __name__ == "__main__":
    print(json.dumps(evaluate_detection(), indent=2))
