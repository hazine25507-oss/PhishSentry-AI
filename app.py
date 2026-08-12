from flask import Flask, render_template, request, jsonify, Response
import json
from core.analyzer import analyze
from core.database import init_db, add_scan, history, stats

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
init_db()

@app.get("/")
def index(): return render_template("index.html")

@app.post("/api/analyze")
def api_analyze():
    payload = request.get_json(silent=True) or {}
    result = analyze(payload)
    result["scan_id"] = add_scan(result["scan_type"], result["target"], result["risk_score"], result["severity"], result["verdict"], result["ml_probability"])
    return jsonify(result)

@app.get("/api/history")
def api_history(): return jsonify(history())

@app.get("/api/stats")
def api_stats(): return jsonify(stats())

@app.get("/api/export/<int:scan_id>")
def api_export(scan_id):
    rows = [r for r in history(500) if r["id"] == scan_id]
    if not rows: return jsonify({"error":"Scan not found"}), 404
    payload = json.dumps(rows[0], indent=2)
    return Response(payload, mimetype="application/json", headers={"Content-Disposition":f"attachment; filename=phishsentry_scan_{scan_id}.json"})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
