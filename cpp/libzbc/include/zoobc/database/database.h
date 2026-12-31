// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#ifndef ZOOBC_DATABASE_DATABASE_H
#define ZOOBC_DATABASE_DATABASE_H

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <atomic>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include "zoobc/common/result.h"

// Forward declare sqlite3 to avoid exposing SQLite in header
struct sqlite3;
struct sqlite3_stmt;

namespace zoobc {
namespace database {

// Forward declarations
class Database;
namespace detail { struct Connection; }

// Row of data from query result
class Row {
public:
    Row() = default;

    // Get column value as int64
    Result<int64_t> GetInt64(size_t column) const;

    // Get column value as string
    Result<std::string> GetString(size_t column) const;

    // Get column value as blob
    Result<std::vector<uint8_t>> GetBlob(size_t column) const;

    // Check if column is NULL
    bool IsNull(size_t column) const;

    // Get number of columns
    size_t GetColumnCount() const;

private:
    friend class Database;
    friend class PreparedStatement;
    std::vector<std::string> columns_;
    std::vector<std::string> values_;
    std::vector<std::vector<uint8_t>> blobs_;  // Separate storage for BLOB data
    std::vector<bool> is_blob_;  // Track which columns are BLOBs
    std::vector<bool> is_null_;  // Track which columns are NULL
};

// Database transaction handle.
// SQLite may end a transaction by itself: a statement in it that meets a full disk, an I/O error or no memory can undo the
// whole transaction, not only itself, and the connection is then outside any transaction. From there to the end of the
// outermost Transaction (its Rollback, or its destructor) every statement on the connection is refused, a Transaction
// opened inside does not start, every Commit is an error and every Rollback says yes (it is done): nothing of a scope whose
// first half is gone is ever written.
class Transaction {
public:
    Transaction(Database* db);
    ~Transaction();

    // Whether the transaction/savepoint successfully started
    Result<void> InitResult() const;

    // Commit transaction
    Result<void> Commit();

    // Rollback transaction
    Result<void> Rollback();

private:
    Database* db_;
    std::unique_lock<std::recursive_mutex> lock_;
    Result<void> init_result_;
    bool committed_;
    bool rolled_back_;
    bool nested_;
    std::string savepoint_name_;
};

// Forward declaration
class PreparedStatement;

// Main database class
class Database {
public:
    Database();
    ~Database();

    // Open database file
    Result<void> Open(const std::string& path);

    // Open database file READ-ONLY (SQLITE_OPEN_READONLY): the connection cannot write to the
    // file under any code path, even if calling code (e.g. schema-migration DDL run by
    // Blockchain::Initialize) attempts to. Used by read-only tooling (e.g. zoobc-replay) that
    // must guarantee it never mutates a source db it doesn't own -- a runtime open-mode
    // guarantee instead of relying on every caller to avoid write calls. Skips the
    // journal_mode=WAL / foreign_keys pragmas from Open() since those attempt a settings write;
    // busy_timeout (session-only, no file write) is still set.
    Result<void> OpenReadOnly(const std::string& path);

    // Close database
    void Close();

    // Check if database is open
    bool IsOpen() const;

    // The file this connection opened ("" before Open; ":memory:" for an in-memory database).
    const std::string& Path() const { return path_; }

    // A time limit for each statement run on this connection: a statement still running after `limit` is cut off and
    // fails (SQLITE_INTERRUPT); the connection stays usable and the next statement has its own limit. Only a connection
    // opened read-only takes one (an API read connection): a connection that can write, the chain's own where blocks
    // are applied, refuses it, so no statement of a block's apply is ever cut off. A zero limit removes it.
    Result<void> SetStatementTimeLimit(std::chrono::milliseconds limit);

    // Execute SQL statement (no result)
    Result<void> Execute(const std::string& sql);

    // Execute query and get results
    Result<std::vector<Row>> Query(const std::string& sql);

    // Execute query and get first row
    Result<Row> QueryOne(const std::string& sql);

    // Prepare a statement for parameterized queries (prevents SQL injection). The statement comes from this connection's
    // statement cache: a text is compiled once and its statement reused, reset with its bindings cleared when its handle
    // is destroyed (database.cpp, "The statement cache"); what a statement answers, and every error and its words, are
    // those of a statement compiled for the call. `sql` is a fixed text: SQL written with data in it (a value, a height,
    // an address, a list whose length is the data's) is prepared with PrepareUncached, so the cache holds a bounded set.
    Result<std::unique_ptr<PreparedStatement>> Prepare(const std::string& sql);

    // The same statement compiled for this call alone and finalized with its handle (Prepare without the cache).
    Result<std::unique_ptr<PreparedStatement>> PrepareUncached(const std::string& sql);

    // The statement cache. On for every connection unless switched off: ZOOBC_STMT_CACHE=0 in the environment, or the
    // node's `[database] statement_cache = false` (SetStatementCacheDefault, before the connections are opened).
    struct StatementCacheStats {
        uint64_t hits = 0;       // a kept statement handed out
        uint64_t misses = 0;     // compiled to be kept
        uint64_t bypassed = 0;   // compiled for the call alone: the cache off, a text that is not a query or a change of
                                 // rows, the schema version unreadable, an attached database
        uint64_t stale = 0;      // a kept statement finalized when the schema changed (or SQLite expired it)
        uint64_t evicted = 0;    // finalized by the bounds (the least recently used first)
        uint64_t dropped = 0;    // not kept when its handle was destroyed (an error step, never stepped, the lock busy)
        size_t idle = 0;         // kept now
        size_t idle_bytes = 0;   // their memory (sqlite3_stmt_status SQLITE_STMTSTATUS_MEMUSED)
    };
    StatementCacheStats CacheStats() const;
    // This connection only (tests): off finalizes every kept statement and compiles every later one for its call.
    void SetStatementCacheEnabled(bool on);
    bool StatementCacheEnabled() const;
    // What this connection's cache does, in words for the log: "on (SQLite x.y.z)", "off (setting ...)", or "bypassed
    // (...)" when every statement is compiled for its call although the setting is on (an attached database, or a
    // SQLite older than 3.39, which cannot tell one).
    std::string StatementCacheState() const;
    // The bounds of this connection's cache: kept statements and their bytes (a statement over the byte bound is not kept).
    void SetStatementCacheLimits(size_t max_statements, size_t max_bytes);
    // The default of every connection constructed after the call (the node's config); ZOOBC_STMT_CACHE=0 wins over it.
    static void SetStatementCacheDefault(bool on);
    static bool StatementCacheDefault();

    // A yes/no question of the program, callable from this connection's SQL as name(text, integer): 1 or 0, NULL for a NULL.
    // For a read that must choose rows by a rule written in code, so that the rule stands in one place. It must answer from its
    // two arguments alone and must not use this database. The first registration of a name stays until the connection closes.
    Result<void> AddPredicate(const std::string& name, std::function<bool(const std::string&, int64_t)> fn);

    // Begin transaction
    Result<void> Begin();

    // Commit transaction
    Result<void> Commit();

    // Rollback transaction
    Result<void> Rollback();

    // Get last insert row ID
    int64_t GetLastInsertRowId() const;

    // Get number of rows affected by last statement
    int GetChanges() const;

    // How many ROLLBACK statements (a whole transaction's, or a savepoint's ROLLBACK TO) this connection has run, and
    // transactions SQLite undid by itself. A value
    // kept in memory from what the database held (a block's kept rent schedule: transaction/lazy_rent.h) is dropped when
    // it moves, since the rows it was read from may be gone.
    uint64_t RollbackCount() const { return rollbacks_.load(std::memory_order_relaxed); }

    // The connection's lock (j63). A caller that must take a lock of its own around statements on this database
    // takes this one FIRST: one lock order everywhere, the database before the caller's locks. A block push holds
    // it for the whole block (Transaction) and takes the transaction pool's locks inside it.
    std::unique_lock<std::recursive_mutex> Lock() const { return std::unique_lock<std::recursive_mutex>(mutex_); }
    // The same without waiting: owns the lock only when no other thread held it.
    std::unique_lock<std::recursive_mutex> TryLock() const { return std::unique_lock<std::recursive_mutex>(mutex_, std::try_to_lock); }

private:
    friend class Transaction;
    friend class PreparedStatement;

    sqlite3* db_;
    std::string path_;
    bool in_transaction_;
    // The connection's lock and its statement cache, shared with every cached statement handed out, so that a handle
    // destroyed after this object still finds them (database.cpp).
    std::shared_ptr<detail::Connection> conn_;
    std::recursive_mutex& mutex_;   // conn_->mutex
    std::atomic<uint64_t> rollbacks_{0};
    // The outermost Transaction open on this connection (under mutex_; null: none), and the failure at which SQLite undid it
    // by itself, if it did ("" otherwise).
    const Transaction* outermost_ = nullptr;
    std::string undone_by_;
    std::set<std::string> predicates_;   // AddPredicate's names on the open connection (under mutex_)

    // Whether the open Transaction is gone (see Transaction), and what a statement of its scope answers then.
    bool TransactionGone() const;
    Error GoneError() const;
    // After a statement that failed: the apply's fault record, and whether the open Transaction ended with it.
    void NoteFailure(int rc, const char* sql, const std::string& message);
    void TransactionEnded(const Transaction* tx);

    Result<void> ExecuteInternal(const std::string& sql);
    Result<std::unique_ptr<PreparedStatement>> Compile(const std::string& sql, bool keep);
};

/**
 * @brief Prepared statement for parameterized queries
 *
 * Prevents SQL injection by using parameter binding instead of
 * string concatenation. Parameters are marked with ? in the SQL.
 *
 * Usage:
 *   auto stmt = db->Prepare("SELECT * FROM accounts WHERE address = ?");
 *   stmt->BindText(1, address);  // Parameters are 1-indexed
 *   auto rows = stmt->Query();
 */
class PreparedStatement {
public:
    PreparedStatement(sqlite3_stmt* stmt, Database* db);
    ~PreparedStatement();

    // Non-copyable
    PreparedStatement(const PreparedStatement&) = delete;
    PreparedStatement& operator=(const PreparedStatement&) = delete;

    // Movable
    PreparedStatement(PreparedStatement&& other) noexcept;
    PreparedStatement& operator=(PreparedStatement&& other) noexcept;

    // Bind parameters (1-indexed to match SQLite convention)
    Result<void> BindInt64(int index, int64_t value);
    Result<void> BindText(int index, const std::string& value);
    Result<void> BindBlob(int index, const std::vector<uint8_t>& value);
    Result<void> BindNull(int index);

    // Execute statement (no result)
    Result<void> Execute();

    // Execute query and get results
    Result<std::vector<Row>> Query();

    // The same rows one at a time, never all in memory (a snapshot's state tables): `each` sees every row in order
    // and may stop the walk by returning an error, which ForEach returns.
    Result<void> ForEach(const std::function<Result<void>(const Row&)>& each);

    // Execute query and get first row
    Result<Row> QueryOne();

    // Reset statement for reuse with new parameters
    Result<void> Reset();

private:
    friend class Database;
    // The statement back to its connection's cache (reset, bindings cleared) or finalized; the handle is empty after.
    void Release() noexcept;

    sqlite3_stmt* stmt_;
    Database* db_;
    // Set when the statement belongs to the cache: its connection, the text it is kept under, the cache's schema epoch
    // it was compiled in, whether a step of its program ever ended in a row or done (always so for one handed out
    // again), and the last step of this use (0: none).
    std::shared_ptr<detail::Connection> conn_;
    std::string sql_;
    uint64_t epoch_ = 0;
    bool confirmed_ = false;
    int last_step_ = 0;
};

}  // namespace database
}  // namespace zoobc

#endif  // ZOOBC_DATABASE_DATABASE_H
