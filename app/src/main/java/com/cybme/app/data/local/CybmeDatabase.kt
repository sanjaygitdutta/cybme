package com.cybme.app.data.local

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "scan_history")
data class ScanHistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val category: String,
    val targetSummary: String,
    val riskLevel: String,
    val headline: String,
    val timestampMs: Long = System.currentTimeMillis()
)

@Entity(tableName = "threat_domains")
data class ThreatDomainEntity(
    @PrimaryKey val domain: String,
    val source: String,
    val updatedAtMs: Long = System.currentTimeMillis()
)

@Entity(tableName = "blocked_numbers")
data class BlockedNumberEntity(
    @PrimaryKey val normalizedNumber: String,
    val label: String,
    val addedAtMs: Long = System.currentTimeMillis()
)

@Entity(tableName = "watched_emails")
data class WatchedEmailEntity(
    @PrimaryKey val email: String,
    val lastBreachCount: Int,
    val lastRiskLevel: String,
    val lastCheckedMs: Long = System.currentTimeMillis()
)

@Dao
interface ScanHistoryDao {
    @Query("SELECT * FROM scan_history ORDER BY timestampMs DESC LIMIT 50")
    fun observeRecent(): Flow<List<ScanHistoryEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entry: ScanHistoryEntity)

    @Query("DELETE FROM scan_history")
    suspend fun clearAll()
}

@Dao
interface ThreatDomainDao {
    @Query("SELECT domain FROM threat_domains")
    suspend fun getAllDomains(): List<String>

    @Query("SELECT COUNT(*) FROM threat_domains")
    fun observeDomainCount(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(domains: List<ThreatDomainEntity>)
}

@Dao
interface BlockedNumberDao {
    @Query("SELECT * FROM blocked_numbers ORDER BY addedAtMs DESC")
    fun observeAll(): Flow<List<BlockedNumberEntity>>

    @Query("SELECT normalizedNumber FROM blocked_numbers")
    suspend fun getAllNumbers(): List<String>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(item: BlockedNumberEntity)

    @Query("DELETE FROM blocked_numbers WHERE normalizedNumber = :number")
    suspend fun delete(number: String)

    @Query("DELETE FROM blocked_numbers")
    suspend fun clearAll()
}

@Dao
interface WatchedEmailDao {
    @Query("SELECT * FROM watched_emails ORDER BY lastCheckedMs DESC")
    fun observeAll(): Flow<List<WatchedEmailEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(item: WatchedEmailEntity)

    @Query("DELETE FROM watched_emails WHERE email = :email")
    suspend fun delete(email: String)

    @Query("DELETE FROM watched_emails")
    suspend fun clearAll()
}

@Database(
    entities = [
        ScanHistoryEntity::class,
        ThreatDomainEntity::class,
        BlockedNumberEntity::class,
        WatchedEmailEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class CybmeDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun threatDomainDao(): ThreatDomainDao
    abstract fun blockedNumberDao(): BlockedNumberDao
    abstract fun watchedEmailDao(): WatchedEmailDao

    companion object {
        fun build(context: Context): CybmeDatabase =
            Room.databaseBuilder(
                context.applicationContext,
                CybmeDatabase::class.java,
                "cybme_security.db"
            ).fallbackToDestructiveMigration().build()
    }
}
