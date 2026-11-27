from app.services.rag_service import rag_service


TEST_QUERIES = [
    "multiple failed logins followed by successful login",
    "privilege escalation after authentication",
    "suspicious outbound network traffic",
    "data exfiltration",
    "lateral movement using remote services",
    "persistence after compromise",
    "command and scripting activity",
]


def main():

    for query in TEST_QUERIES:

        print("\n" + "=" * 80)

        print(
            f"QUERY: {query}"
        )

        print("=" * 80)

        results = rag_service.search(
            query,
            top_k=3,
        )

        for index, result in enumerate(
            results,
            start=1,
        ):

            print(
                f"\n[{index}] "
                f"Score: {result['score']}"
            )

            print(
                f"Source: "
                f"{result['metadata'].get('source')}"
            )

            print(
                result["content"][:500]
            )


if __name__ == "__main__":
    main()