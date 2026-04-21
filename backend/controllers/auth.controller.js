import User from "../models/user.model.js";
import jwt from "jsonwebtoken";
import { redis } from "../libs/redis.js";

const generateTokens = (userId) => {
    const accessToken = jwt.sign({ userId }, process.env.ACCESS_TOKEN_SECRET, { expiresIn: "15m" });
    const refreshToken = jwt.sign({ userId }, process.env.REFRESH_TOKEN_SECRET, { expiresIn: "7d" });
    return { accessToken, refreshToken };
}

const storedRefreshTokens = async (userId, refreshToken) => {
    // Store the refresh token in Redis with an expiration time
    await redis.set(`refreshToken:${userId}`, refreshToken, 'EX', 7 * 24 * 60 * 60); // 7 days
}

const  setCookie = (accessToken, refreshToken, res) => {
    res.cookie("accessToken", accessToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        maxAge: 15 * 60 * 1000, // 15 minutes
    });
    res.cookie("refreshToken", refreshToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
    });

};

export const signup = async(req, res) => { 
    try {
        const { name, email, password } = req.body;

        // Check if user already exists
        const existingUser = await User.findOne({ name });
        if (existingUser) {
            return res.status(400).json({ message: "User already exists" });
        }

        const existingEmail = await User.findOne({ email });
        if (existingEmail) {
            return res.status(400).json({ message: "User already exists" });
        }

        const newUser = new User({
            name,
            email,
            password
        });

        await newUser.save();

        const {accessToken, refreshToken} = generateTokens(newUser._id);
        await storedRefreshTokens(newUser._id, refreshToken);
        
        setCookie(accessToken, refreshToken, res);

        res.status(201).json({ message: "User created successfully", user: {
            id: newUser._id,
            name: newUser.name,
            email: newUser.email,
            roles: newUser.roles,
            cartItems: newUser.cartItems,
        } });
    } catch (error) {
        console.log("Error in signup controller:", error.message);
        res.status(500).json({ message: "Server error", error: error.message });
    }
};
export const login = async(req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ email });  
        if (!user) {
            return res.status(400).json({ message: "Invalid username or password" });
        }
        const isMatch = await user.comparePassword(password);
        if (!isMatch) {
            return res.status(400).json({ message: "Invalid username or password" });
        }

        const {accessToken, refreshToken} = generateTokens(user._id);
        await storedRefreshTokens(user._id, refreshToken);
        setCookie(accessToken, refreshToken, res);

        res.status(200).json({ message: "Logged in successfully", user: {
            id: user._id,
            name: user.name,
            email: user.email,
            roles: user.roles,
        } });
    } catch (error) {
        console.log("Error in login controller:", error.message);
        res.status(500).json({ message: "Server error", error: error.message });
    }
};
export const logout = async(req, res) => {
    try {
        const refreshToken = req.cookies.refreshToken;
        if (refreshToken) {
            const decoded = jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET);
            await redis.del(`refreshToken:${decoded.userId}`);
        }
        
        res.clearCookie("accessToken");
        res.clearCookie("refreshToken");
        res.status(200).json({ message: "Logged out successfully" });
    } catch (error) {
        console.log("Error in logout controller:", error.message);
        res.status(500).json({ message: "Server error", error: error.message });
    }
};

export const refreshToken = async(req, res) => {
    try {
        const refreshToken = req.cookies.refreshToken;
        if (!refreshToken) {
            return res.status(401).json({ message: "No refresh token provided" });
        }

        const decoded = jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET);
        const storedToken = await redis.get(`refreshToken:${decoded.userId}`);
        if (storedToken !== refreshToken) {
            return res.status(401).json({ message: "Invalid refresh token" });
        }

        const accessToken = jwt.sign({ userId: decoded.userId }, process.env.ACCESS_TOKEN_SECRET, { expiresIn: "15m" });
        res.cookie("accessToken", accessToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "strict",
            maxAge: 15 * 60 * 1000, // 15 minutes
        });
        res.status(200).json({ message: "Token refreshed successfully" });
    }
    catch (error) {
        console.log("Error in refresh token controller:", error.message);
        res.status(500).json({ message: "Server error", error: error.message });
    }
}

export const getProfile = async (req, res) => {
	try {
		res.json(req.user);
	} catch (error) {
		res.status(500).json({ message: "Server error", error: error.message });
	}
};