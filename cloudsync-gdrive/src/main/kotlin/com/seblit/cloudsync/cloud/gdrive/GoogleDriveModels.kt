package com.seblit.cloudsync.cloud.gdrive

import kotlinx.serialization.Serializable

@Serializable
internal data class GoogleDriveFileDto(
    val id: String,
    val name: String,
    val createdTime: String? = null,
    val modifiedTime: String? = null,
    val mimeType: String? = null,
)

@Serializable
internal data class GoogleDriveFileListDto(
    val nextPageToken: String? = null,
    val files: List<GoogleDriveFileDto> = emptyList(),
)

@Serializable
internal data class GoogleDriveCreateFileRequest(
    val name: String,
    val mimeType: String? = null,
    val parents: List<String> = emptyList(),
)
