from sentinel.scanner import find_python_files
from sentinel.analyzer import analyze_file
from sentinel.llm import LLMEngine, LLMAnalysisError


class HybridAnalysisEngine:

    def __init__(self, llm_engine=None):
        self.llm_engine = llm_engine

    def scan(
        self, target: str, use_ai: bool = False
    ) -> list[dict]:

        files = find_python_files(target)
        results = []
        ai_cache = {}

        for file in files:

            findings = analyze_file(file)

            for finding in findings:

                result = {
                    key: value
                    for key, value in finding.items()
                    if key != "code"
                }

                result["ai_analysis"] = None
                result["ai_status"] = "disabled"

                if use_ai:

                    rule_id = finding["rule_id"]

                    if rule_id not in ai_cache:

                        try:
                            if self.llm_engine is None:
                                self.llm_engine = LLMEngine()

                            analysis = (
                                self.llm_engine.analyze_finding(
                                    finding
                                )
                            )

                            ai_cache[rule_id] = (
                                analysis.model_dump(),
                                "completed",
                            )

                        except (
                            LLMAnalysisError,
                            ValueError,
                        ):
                            ai_cache[rule_id] = (
                                None,
                                "unavailable",
                            )

                    analysis, status = ai_cache[rule_id]

                    result["ai_analysis"] = (
                        analysis.copy()
                        if analysis is not None
                        else None
                    )

                    result["ai_status"] = status

                results.append(result)

        return results