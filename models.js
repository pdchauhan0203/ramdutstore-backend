import mongoose from "mongoose";

const productSchema = new mongoose.Schema(
  {
    id: { type: Number, required: true, unique: true, index: true },
    name: { type: String, required: true, trim: true },
    company: { type: String, default: "", trim: true, index: true },
    netPrice: { type: Number, default: 0 },
    category: { type: String, default: "અન્ય", trim: true },
    unit: { type: String, enum: ["kg", "piece"], default: "piece" },
    quantity: { type: Number, default: 0 }
  },
  { timestamps: true, versionKey: false }
);

const categorySchema = new mongoose.Schema(
  {
    id: { type: Number, required: true, unique: true, index: true },
    name: { type: String, required: true, trim: true },
    unit: { type: String, enum: ["kg", "piece"], default: "kg" }
  },
  { timestamps: true, versionKey: false }
);

const companySchema = new mongoose.Schema(
  {
    id: { type: Number, required: true, unique: true, index: true },
    name: { type: String, required: true, trim: true, index: true }
  },
  { timestamps: true, versionKey: false }
);

const authConfigSchema = new mongoose.Schema(
  {
    key: { type: String, required: true, unique: true },
    pinHash: { type: String, required: true }
  },
  { timestamps: true, versionKey: false }
);

export const Product =
  mongoose.models.Product || mongoose.model("Product", productSchema);
export const Category =
  mongoose.models.Category || mongoose.model("Category", categorySchema);
export const Company =
  mongoose.models.Company || mongoose.model("Company", companySchema);
export const AuthConfig =
  mongoose.models.AuthConfig || mongoose.model("AuthConfig", authConfigSchema);
