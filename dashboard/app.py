import streamlit as st
import pandas as pd
import plotly.express as px
from sqlalchemy import text

from backend.database import get_banking_engine, get_audit_engine
from backend.detection.classifier import PIIDetectionEngine
from backend.security.policies import PolicyManager
from backend.security.rbac import RBACEngine
from backend.query_engine.rewriter import SQLMaskingRewriter
from backend.audit.logger import AuditLogger
from backend.audit.integrity import verify_audit_chain

st.set_page_config(
    page_title="Smart Data Masking System | Banking PII Security",
    page_icon="🛡️",
    layout="wide"
)

# Custom styling for a clean banking security look
st.markdown("""
<style>
    .metric-card {
        background-color: #0e1117;
        border: 1px solid #262730;
        border-radius: 8px;
        padding: 16px;
    }
    .stCodeBlock { border-radius: 6px; }
</style>
""", unsafe_allow_html=True)

# Sidebar Controls
st.sidebar.title("🛡️ SecureBank Masking")
st.sidebar.caption("Dynamic PII & Financial Data Protection")

db_backend = st.sidebar.selectbox("Database Backend", ["sqlite", "postgresql"], index=0)
active_role = st.sidebar.selectbox(
    "Active Employee Role",
    ["CUSTOMER_SUPPORT", "DATA_ANALYST", "DATABASE_ADMIN"],
    index=0
)

role_users = {
    "CUSTOMER_SUPPORT": "EMP_101 (Ananya Sharma)",
    "DATA_ANALYST": "EMP_202 (Rohan Verma)",
    "DATABASE_ADMIN": "EMP_999 (Vikram Rao)"
}
st.sidebar.info(f"**Logged in as:**\n{role_users[active_role]}")

page = st.sidebar.radio(
    "Navigation",
    [
        "1. Overview",
        "2. Database Explorer",
        "3. Sensitive Data Detection",
        "4. Query Playground",
        "5. Role Switcher (Side-by-Side)",
        "6. Audit Logs & Integrity"
    ]
)

# Initialize core engines
try:
    engine = get_banking_engine(backend=db_backend, readonly=True)
    audit_engine = get_audit_engine()
    audit_logger = AuditLogger(audit_engine)
    detector = PIIDetectionEngine(engine)
    catalog = detector.load_catalog()
    policy_manager = PolicyManager()
    rbac = RBACEngine(policy_manager, catalog)
    rewriter = SQLMaskingRewriter(rbac)
except Exception as e:
    st.error(f"Database Connection Error ({db_backend}): {e}")
    st.stop()


def run_safe_query(sql_query: str, role_name: str):
    rewritten, masks = rewriter.rewrite(sql_query, role=role_name, dialect=db_backend)
    with engine.connect() as conn:
        rows = [dict(r) for r in conn.execute(text(rewritten)).mappings().all()]
    audit_logger.log_event(
        user_id=role_users[role_name].split()[0],
        user_role=role_name,
        original_query=sql_query,
        rewritten_query=rewritten,
        masked_columns=masks,
        execution_status="SUCCESS"
    )
    return rewritten, masks, pd.DataFrame(rows)


# ============================================================================
# PAGE 1: OVERVIEW
# ============================================================================
if page == "1. Overview":
    st.title("🛡️ Smart Data Masking System for PII Protection")
    st.markdown(
        "Real-time SQL query interception, automatic PII discovery, and role-based database-side "
        "masking without modifying underlying banking records."
    )

    tables = ["branches", "employees", "customers", "kyc", "accounts", "cards", "transactions", "beneficiaries", "support_tickets"]
    total_rows = 0
    with engine.connect() as conn:
        for t in tables:
            total_rows += conn.execute(text(f"SELECT COUNT(*) FROM {t}")).fetchone()[0]

    pii_high = sum(1 for c in catalog if c["category"] == "PII_HIGH")
    fin_conf = sum(1 for c in catalog if c["category"] == "FINANCIAL_CONFIDENTIAL")
    total_sens = pii_high + fin_conf

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Database Tables", len(tables))
    c2.metric("Total Synthetic Records", f"{total_rows:,}")
    c3.metric("Sensitive Columns", total_sens)
    c4.metric("PII_HIGH Columns", pii_high)
    c5.metric("FINANCIAL_CONFIDENTIAL", fin_conf)

    st.divider()
    col_left, col_right = st.columns([1, 1])

    with col_left:
        st.subheader("Sensitivity Classification Breakdown")
        df_cat = pd.DataFrame(catalog)
        counts = df_cat["category"].value_counts().reset_index()
        counts.columns = ["Category", "Column Count"]
        fig = px.pie(counts, names="Category", values="Column Count", hole=0.45)
        st.plotly_chart(fig, use_container_width=True)

    with col_right:
        st.subheader("Recent Access Activity")
        recent_logs = audit_logger.fetch_logs(limit=8)
        if recent_logs:
            df_logs = pd.DataFrame(recent_logs)[["timestamp", "user_role", "execution_status", "original_query"]]
            st.dataframe(df_logs, use_container_width=True, hide_index=True)
        else:
            st.info("No queries executed yet. Try the Query Playground or Role Switcher!")


# ============================================================================
# PAGE 2: DATABASE EXPLORER
# ============================================================================
elif page == "2. Database Explorer":
    st.title("🗄️ Fictional Banking Database Explorer")
    st.caption("9 Relational Tables | Read-Only Inspection | Synthetic Indian Banking Dataset")

    tables = ["branches", "employees", "customers", "kyc", "accounts", "cards", "transactions", "beneficiaries", "support_tickets"]
    selected_table = st.selectbox("Select Table to Inspect", tables)

    col_meta = [c for c in catalog if c["table_name"] == selected_table]
    st.subheader(f"Schema Structure: `{selected_table}`")
    st.dataframe(
        pd.DataFrame(col_meta)[["column_name", "data_type", "category", "semantic_type"]],
        use_container_width=True,
        hide_index=True
    )

    st.subheader(f"Sample Records (Role-Masked View for `{active_role}`)")
    try:
        _, _, df_sample = run_safe_query(f"SELECT * FROM {selected_table} LIMIT 10", active_role)
        st.dataframe(df_sample, use_container_width=True, hide_index=True)
    except Exception as e:
        st.warning(f"Access Restricted for `{active_role}`: {e}")


# ============================================================================
# PAGE 3: SENSITIVE DATA DETECTION
# ============================================================================
elif page == "3. Sensitive Data Detection":
    st.title("🔍 Automatic PII & Financial Sensitivity Detection")

    col1, col2 = st.columns([3, 1])
    with col2:
        if st.button("🔄 Re-Scan Database Schema", use_container_width=True):
            catalog = detector.scan_database(preserve_overrides=True)
            st.success("Database scan completed!")

    df_cat = pd.DataFrame(catalog)
    filter_cat = st.multiselect(
        "Filter by Category",
        ["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "PUBLIC", "REVIEW_REQUIRED"],
        default=["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "REVIEW_REQUIRED"]
    )
    filtered_df = df_cat[df_cat["category"].isin(filter_cat)]
    st.dataframe(filtered_df, use_container_width=True, hide_index=True)

    st.divider()
    st.subheader("🛠️ Manual Sensitivity Classification Override (Admin Only)")
    if active_role != "DATABASE_ADMIN":
        st.warning("Switch to `DATABASE_ADMIN` in the sidebar to modify column sensitivity tags.")
    else:
        c1, c2, c3, c4 = st.columns([2, 2, 2, 1])
        t_sel = c1.selectbox("Table", sorted(df_cat["table_name"].unique()))
        c_sel = c2.selectbox("Column", df_cat[df_cat["table_name"] == t_sel]["column_name"].tolist())
        new_cat = c3.selectbox("New Category", ["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "PUBLIC", "REVIEW_REQUIRED"])
        if c4.button("Apply Tag", use_container_width=True):
            detector.update_classification(t_sel, c_sel, new_cat)
            st.success(f"Updated {t_sel}.{c_sel} -> {new_cat}")
            st.rerun()


# ============================================================================
# PAGE 4: QUERY PLAYGROUND
# ============================================================================
elif page == "4. Query Playground":
    st.title("⚡ SQL Query Interception & Rewriting Playground")
    st.caption(f"Executing as **{active_role}** via Read-Only SQLGlot Masking Gateway")

    presets = {
        "Customer Profile & Contact": "SELECT customer_id, full_name, email, phone_number, city FROM customers LIMIT 10;",
        "Cards & Expiry Details": "SELECT card_id, account_id, card_number, card_type, expiry_date, cvv FROM cards LIMIT 10;",
        "Customer KYC Records": "SELECT kyc_id, customer_id, pan_number, aadhaar_number, kyc_status FROM kyc LIMIT 10;",
        "Account Balances": "SELECT account_id, customer_id, account_number, account_type, balance FROM accounts LIMIT 10;",
        "High-Value Transactions": "SELECT transaction_id, account_id, transaction_type, amount, merchant_name, transaction_date FROM transactions LIMIT 10;",
        "Attempt Unauthorized UPDATE (Blocked)": "UPDATE customers SET full_name = 'Hacked' WHERE customer_id = 1;"
    }
    chosen_preset = st.selectbox("Load Sample Query", list(presets.keys()))
    sql_input = st.text_area("SQL SELECT Query", value=presets[chosen_preset], height=110)

    if st.button("▶️ Execute Query", type="primary"):
        try:
            rewritten_sql, masks, df_res = run_safe_query(sql_input, active_role)
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("**Original SQL Query**")
                st.code(sql_input, language="sql")
            with c2:
                st.markdown("**Rewritten SQL (Executed in DB)**")
                st.code(rewritten_sql, language="sql")

            if masks:
                st.markdown("**Applied Masking Rules**")
                st.dataframe(pd.DataFrame(masks), use_container_width=True, hide_index=True)
            else:
                st.info("No masking transformations required for this query/role.")

            st.markdown(f"**Query Results ({len(df_res)} rows)**")
            st.dataframe(df_res, use_container_width=True, hide_index=True)

        except Exception as e:
            audit_logger.log_event(
                user_id=role_users[active_role].split()[0],
                user_role=active_role,
                original_query=sql_input,
                rewritten_query="",
                masked_columns=[],
                execution_status=f"BLOCKED: {str(e)}"
            )
            st.error(f"🚫 Query Blocked by Security Gateway: {e}")


# ============================================================================
# PAGE 5: ROLE SWITCHER (SIDE-BY-SIDE COMPARISON)
# ============================================================================
elif page == "5. Role Switcher (Side-by-Side)":
    st.title("👥 Multi-Role Dynamic Masking Comparison")
    st.markdown("Run the **exact same SQL query** simultaneously across all three banking roles to compare data visibility.")

    demo_queries = {
        "Customers Table (PII Comparison)": "SELECT customer_id, full_name, email, phone_number, city FROM customers LIMIT 6;",
        "Cards Table (Partial vs HMAC vs Raw)": "SELECT card_id, card_number, card_type, expiry_date, cvv FROM cards LIMIT 6;",
        "Customer + Card JOIN": (
            "SELECT c.customer_id, c.full_name, c.phone_number, cd.card_number, cd.card_type "
            "FROM customers c JOIN accounts a ON c.customer_id = a.customer_id "
            "JOIN cards cd ON a.account_id = cd.account_id LIMIT 6;"
        )
    }
    selected_demo = st.selectbox("Choose Comparison Query", list(demo_queries.keys()))
    comp_sql = st.text_area("Query to Compare", value=demo_queries[selected_demo], height=90)

    if st.button("⚖️ Compare Across All 3 Roles", type="primary"):
        cols = st.columns(3)
        roles_list = ["CUSTOMER_SUPPORT", "DATA_ANALYST", "DATABASE_ADMIN"]
        titles = ["🎧 Customer Support", "📊 Data Analyst", "🔑 Database Admin"]

        for idx, r_name in enumerate(roles_list):
            with cols[idx]:
                st.subheader(titles[idx])
                try:
                    rewritten, masks, df_out = run_safe_query(comp_sql, r_name)
                    st.caption(f"Masks applied: {len(masks)}")
                    st.dataframe(df_out, use_container_width=True, hide_index=True)
                    with st.expander("View Rewritten SQL"):
                        st.code(rewritten, language="sql")
                except Exception as e:
                    st.error(f"Blocked: {e}")


# ============================================================================
# PAGE 6: AUDIT LOGS & INTEGRITY
# ============================================================================
elif page == "6. Audit Logs & Integrity":
    st.title("📜 Tamper-Evident Security Audit Logs")

    integrity = verify_audit_chain(audit_engine)
    if integrity["valid"]:
        st.success(f"✅ {integrity['message']}")
    else:
        st.error(f"🚨 {integrity['message']}")

    logs = audit_logger.fetch_logs(limit=100)
    if logs:
        df_audit = pd.DataFrame(logs)
        st.dataframe(
            df_audit[["log_id", "timestamp", "user_id", "user_role", "execution_status", "sensitive_columns", "original_query", "record_hash"]],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No audit records found yet.")
