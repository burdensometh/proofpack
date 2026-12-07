mod plan;
mod reader;
mod receipt;
mod session;

pub use plan::{ChunkSlice, RangePlan, RangeRequest};
pub use reader::{RangeReader, RangeResponse};
pub use receipt::{ReadBlockRecord, ReadFault, ReadReceipt, ReadReceiptStatus};
pub use session::{RangeBlock, RangeReadSession};

/// Alternative name for the receipt of a resumable ranged read.
pub type RangeReadReceipt = ReadReceipt;

/// Alternative names for one completed, receipted plan block.
pub type ReadReceiptBlock = ReadBlockRecord;
pub type ReadBlock = ReadBlockRecord;
