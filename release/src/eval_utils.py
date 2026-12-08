"""Thứ tự 6 nhóm của V27 (= train_v26.GROUPS, run_config.groups). Tên file theo quy ước hạ tầng
(aiws_ci.scoring.WINDOW_SCRIPTS khóa sha scripts/eval_utils.py); infer_window.py lấy GROUPS từ đây như V25."""
GROUPS = ["PATH_TRAVERSAL", "XSS", "OS_COMMAND_INJECTION", "SQL_INJECTION", "INSECURE_AUTHENTICATION",
          "HARDCODED_CREDENTIALS"]
