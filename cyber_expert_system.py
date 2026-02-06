import pandas as pd

df = pd.read_csv("rules.csv")

def evaluate_condition(condition, facts):
    condition = condition.strip()
    if " and " in condition:
        return all(evaluate_condition(c, facts) for c in condition.split(" and "))
    if " or " in condition:
        return any(evaluate_condition(c, facts) for c in condition.split(" or "))
    if "==" in condition:
        key, value = condition.split("==")
        key = key.strip()
        # Return False if key doesn't exist in facts
        if key not in facts:
            return False
        return str(facts.get(key)) == value.strip().strip("'")
    if ">" in condition:
        key, value = condition.split(">")
        key = key.strip()
        # Return False if key doesn't exist in facts
        if key not in facts:
            return False
        return float(facts.get(key)) > float(value)
    if "<" in condition:
        key, value = condition.split("<")
        key = key.strip()
        # Return False if key doesn't exist in facts
        if key not in facts:
            return False
        return float(facts.get(key)) < float(value)
    return False

def forward_chaining(rules_df, facts):
    fired = set()
    reasoning = []
    updated = True
    while updated:
        updated = False
        for _, row in rules_df.iterrows():
            rid = row["Rule_ID"]
            if rid in fired:
                continue
            if evaluate_condition(row["Conditions"], facts):
                facts[row["Risk_Output"]] = row["Risk_Value"]
                fired.add(rid)
                reasoning.append({
                    "Rule": rid,
                    "Inference": f"{row['Risk_Output']} = {row['Risk_Value']}",
                    "Recommendation": row["Recommendation"]
                })
                updated = True
    return facts, reasoning
